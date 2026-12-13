package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/TernuxPJ/OryvexWPlus/app"
	p "github.com/TernuxPJ/OryvexWPlus/psiphon"
	"github.com/TernuxPJ/OryvexWPlus/warp"
	"github.com/TernuxPJ/OryvexWPlus/wiresocks"
	"github.com/adrg/xdg"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

var countryNames = map[string]string{
	"DE": "Germany",
	"AT": "Austria",
	"AU": "Australia",
	"BE": "Belgium",
	"BG": "Bulgaria",
	"CA": "Canada",
	"CH": "Switzerland",
	"CZ": "Czechia",
	"DK": "Denmark",
	"EE": "Estonia",
	"ES": "Spain",
	"FI": "Finland",
	"FR": "France",
	"GB": "United Kingdom",
	"HR": "Croatia",
	"HU": "Hungary",
	"IE": "Ireland",
	"IN": "India",
	"IT": "Italy",
	"JP": "Japan",
	"LV": "Latvia",
	"NL": "Netherlands",
	"NO": "Norway",
	"PL": "Poland",
	"PT": "Portugal",
	"RO": "Romania",
	"RS": "Serbia",
	"SE": "Sweden",
	"SG": "Singapore",
	"SK": "Slovakia",
	"US": "United States",
}

func countryLabel(code string) string {
	if code == "" {
		return "Auto"
	}
	if name, ok := countryNames[code]; ok {
		return fmt.Sprintf("%s · %s", code, name)
	}
	return code
}

var (
	colBorder       = lipgloss.Color("#263145")
	colBorderActive = lipgloss.Color("#00D4FF")
	colAccent       = lipgloss.Color("#00D4FF")
	colAccentBg     = lipgloss.Color("#0B2239")
	colIndigo       = lipgloss.Color("#818CF8")
	colGreen        = lipgloss.Color("#22C55E")
	colGreenBg      = lipgloss.Color("#0A2618")
	colAmber        = lipgloss.Color("#F59E0B")
	colAmberBg      = lipgloss.Color("#261B0A")
	colRed          = lipgloss.Color("#EF4444")
	colRedBg        = lipgloss.Color("#2B1115")
	colText         = lipgloss.Color("#E2E8F0")
	colMuted        = lipgloss.Color("#64748B")
	colSubtle       = lipgloss.Color("#94A3B8")
	colKeyBg        = lipgloss.Color("#162033")
	colSelectBg     = lipgloss.Color("#142640")
)

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

type tuiLogEntry struct {
	Time    string
	Level   string
	Message string
	Meta    string
}

type (
	tickMsg      time.Time
	logMsg       tuiLogEntry
	connectedMsg app.ConnectedInfo
	tunnelErrMsg struct{ err error }
	tunnelEndMsg struct{}
	stageMsg     struct {
		stage    int // 0=idle, 1=identity, 2=warp, 3=psiphon, 4=connected
		state    string
		endpoint string
	}
)

type tuiSlogHandler struct {
	send    func(tea.Msg)
	verbose bool
	attrs   []slog.Attr
}

func (h *tuiSlogHandler) Enabled(_ context.Context, lvl slog.Level) bool {
	if h.verbose {
		return lvl >= slog.LevelDebug
	}
	return lvl >= slog.LevelInfo
}

func (h *tuiSlogHandler) Handle(_ context.Context, r slog.Record) error {
	if !h.verbose && r.Level == slog.LevelError && r.Message == "ping error" {
		return nil
	}
	if !h.verbose && r.Level == slog.LevelWarn && (strings.Contains(r.Message, "connection reset by peer") || strings.Contains(r.Message, "wsarecv:") || strings.Contains(r.Message, "use of closed network connection")) {
		return nil
	}
	if false {
		return nil
	}
	lvl := "INFO"
	switch {
	case r.Level >= slog.LevelError:
		lvl = "ERR"
	case r.Level >= slog.LevelWarn:
		lvl = "WARN"
	default:
		low := strings.ToLower(r.Message)
		if strings.Contains(low, "successful") ||
			strings.Contains(low, "established") ||
			strings.Contains(low, "connected") ||
			strings.Contains(low, "recovered") ||
			strings.Contains(low, "serving") ||
			strings.Contains(low, "migrated") {
			lvl = "OK"
		}
	}

	var parts []string
	var foundEndpoint string
	collect := func(a slog.Attr) {
		if a.Key == "" {
			return
		}
		v := a.Value.String()
		parts = append(parts, fmt.Sprintf("%s=%s", a.Key, v))
		if a.Key == "primary" || a.Key == "endpoint" {
			foundEndpoint = v
		}
	}
	for _, a := range h.attrs {
		collect(a)
	}
	r.Attrs(func(a slog.Attr) bool {
		collect(a)
		return true
	})

	low := strings.ToLower(r.Message)
	switch {
	case strings.Contains(low, "loaded warp identity") || strings.Contains(low, "migrated existing"):
		h.send(stageMsg{stage: 2, state: "scanning"})
	case strings.Contains(low, "scanner mode") || strings.Contains(low, "fresh endpoint scan"):
		h.send(stageMsg{stage: 2, state: "scanning"})
	case strings.Contains(low, "clean warp endpoints") || strings.Contains(low, "connecting warp edge"):
		h.send(stageMsg{stage: 2, state: "connecting", endpoint: foundEndpoint})
	case strings.Contains(low, "establishing psiphon") || strings.Contains(low, "starting psiphon"):
		h.send(stageMsg{stage: 3, state: "connecting"})
	}

	h.send(logMsg{
		Time:    r.Time.Format("15:04:05"),
		Level:   lvl,
		Message: r.Message,
		Meta:    strings.Join(parts, "  "),
	})
	return nil
}

func (h *tuiSlogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	merged := make([]slog.Attr, 0, len(h.attrs)+len(attrs))
	merged = append(merged, h.attrs...)
	merged = append(merged, attrs...)
	return &tuiSlogHandler{send: h.send, verbose: h.verbose, attrs: merged}
}

func (h *tuiSlogHandler) WithGroup(_ string) slog.Handler { return h }

type tuiModel struct {
	ctx      context.Context
	cfg      *rootConfig
	cacheDir string
	progMu   *sync.Mutex
	prog     **tea.Program

	width  int
	height int

	state       string // disconnected, scanning, connecting, connected, error
	stage       int    // 0=idle, 1=identity, 2=warp, 3=psiphon, 4=connected
	mode        string // cfon, warp, gool
	country     string
	bind        string
	dns         string
	scan        bool
	sysProxy    bool
	endpoint    string
	lastError   string
	startedAt   time.Time
	connectedAt time.Time
	spinIdx     int

	logs         []tuiLogEntry
	scrollOffset int

	settings           UserSettings
	draftSettings      UserSettings
	settingsOpen       bool
	settingsTab        int
	settingsCursor     int
	settingsEditing    bool
	settingsEditBuf    string
	settingsBanner     string
	pickerFromSettings bool

	pickerOpen   bool
	pickerQuery  string
	pickerCursor int

	tunnelCancel context.CancelFunc
	tunnelDone   chan struct{}
	tunnelGen    int
}

func newTUIModel(ctx context.Context, cfg *rootConfig, progPtr **tea.Program, progMu *sync.Mutex) *tuiModel {
	cacheDir := cfg.cacheDir
	switch {
	case cacheDir != "":
	case xdg.CacheHome != "":
		cacheDir = path.Join(xdg.CacheHome, appName)
	case os.Getenv("HOME") != "":
		cacheDir = path.Join(os.Getenv("HOME"), ".cache", appName)
	default:
		cacheDir = "oryvexwplus_cache"
	}

	s := loadSettings(cacheDir)
	if cfg.gool {
		s.Mode = "gool"
	} else if cfg.psiphon {
		s.Mode = "cfon"
	} else if cfg.endpoint != "" {
		s.Mode = "warp"
	}
	if cfg.country != "" {
		s.Country = cfg.country
	}
	if cfg.bind != "" && cfg.bind != "127.0.0.1:8086" {
		s.Bind = cfg.bind
	}
	if cfg.dns != "" && cfg.dns != "1.1.1.1" {
		s.DNS = cfg.dns
	}
	if cfg.endpoint != "" {
		s.Endpoint = cfg.endpoint
	}
	if cfg.key != "" {
		s.Key = cfg.key
	}
	if cfg.sysProxy {
		s.SysProxy = true
	}
	if cfg.mtu >= 1200 && cfg.mtu <= 1500 {
		s.MTU = cfg.mtu
	}
	if cfg.keepAlive > 0 {
		s.KeepAlive = cfg.keepAlive
	}
	if cfg.trick != "" {
		s.Trick = cfg.trick
	}
	if cfg.rounds > 0 {
		s.MaxRounds = cfg.rounds
	}
	if cfg.psiphonTimeout > 0 {
		s.PsiphonTimeout = cfg.psiphonTimeout
	}
	if cfg.noWatchdog {
		s.Watchdog = false
	}
	if cfg.verbose {
		s.Verbose = true
	}

	return &tuiModel{
		ctx:           ctx,
		cfg:           cfg,
		cacheDir:      cacheDir,
		progMu:        progMu,
		prog:          progPtr,
		width:         96,
		height:        28,
		state:         "disconnected",
		mode:          s.Mode,
		country:       s.Country,
		bind:          s.Bind,
		dns:           s.DNS,
		scan:          s.Scan,
		sysProxy:      s.SysProxy,
		settings:      s,
		draftSettings: s,
		logs:          make([]tuiLogEntry, 0, 200),
	}
}

func (m *tuiModel) sendMsg(msg tea.Msg) {
	m.progMu.Lock()
	p := *m.prog
	m.progMu.Unlock()
	if p != nil {
		p.Send(msg)
	}
}

func (m *tuiModel) addLocalLog(level, msg, meta string) {
	m.logs = append(m.logs, tuiLogEntry{
		Time:    time.Now().Format("15:04:05"),
		Level:   level,
		Message: msg,
		Meta:    meta,
	})
	if len(m.logs) > 300 {
		m.logs = m.logs[len(m.logs)-300:]
	}
}

func (m *tuiModel) applyAndSaveSettings(s UserSettings) {
	m.settings = s
	m.mode = s.Mode
	m.country = s.Country
	m.bind = s.Bind
	m.dns = s.DNS
	m.scan = s.Scan
	m.sysProxy = s.SysProxy
	if err := saveSettings(m.cacheDir, s); err != nil {
		m.addLocalLog("WARN", "failed to save settings.json", err.Error())
	} else {
		m.addLocalLog("OK", "saved pro settings", fmt.Sprintf("mtu=%d  trick=%s  keepalive=%ds", s.MTU, s.Trick, s.KeepAlive))
	}
}

func (m *tuiModel) startTunnel() {
	prevDone := m.stopTunnel(false)

	bindAddrPort, err := netip.ParseAddrPort(m.bind)
	if err != nil {
		m.state = "error"
		m.lastError = "invalid bind: " + err.Error()
		m.addLocalLog("ERR", m.lastError, "")
		return
	}
	dnsAddr, err := netip.ParseAddr(m.dns)
	if err != nil {
		m.state = "error"
		m.lastError = "invalid DNS: " + err.Error()
		m.addLocalLog("ERR", m.lastError, "")
		return
	}

	tCtx, cancel := context.WithCancel(m.ctx)
	doneCh := make(chan struct{})
	m.tunnelCancel = cancel
	m.tunnelDone = doneCh
	m.tunnelGen++
	gen := m.tunnelGen

	m.endpoint = ""
	m.lastError = ""
	m.connectedAt = time.Time{}
	m.startedAt = time.Now()
	m.stage = 1
	if m.scan {
		m.state = "scanning"
	} else {
		m.state = "connecting"
	}

	useV4, useV6 := true, true
	switch m.settings.IPVersion {
	case "v4":
		useV6 = false
	case "v6":
		useV4 = false
	}
	opts := app.WarpOptions{
		Bind:            bindAddrPort,
		Endpoint:        m.settings.Endpoint,
		License:         m.settings.Key,
		DnsAddr:         dnsAddr,
		Gool:            m.mode == "gool",
		FwMark:          m.cfg.fwmark,
		WireguardConfig: m.cfg.wgConf,
		Reserved:        m.cfg.reserved,
		TestURL:         m.settings.TestURL,
		CacheDir:        m.cacheDir,
		MTU:             m.settings.MTU,
		KeepAlive:       m.settings.KeepAlive,
		Trick:           m.settings.Trick,
		MaxRounds:       m.settings.MaxRounds,
		Watchdog:        m.settings.Watchdog,
		PsiphonTimeout:  m.settings.PsiphonTimeout,
		OnConnected: func(info app.ConnectedInfo) {
			m.sendMsg(connectedMsg(info))
		},
	}
	if m.mode == "cfon" {
		opts.Psiphon = &app.PsiphonOptions{Country: m.country}
	}
	if m.scan && m.settings.Endpoint == "" {
		opts.Scan = &wiresocks.ScanOptions{V4: useV4, V6: useV6, MaxRTT: time.Duration(m.settings.MaxRTTMs) * time.Millisecond}
	}
	if opts.Endpoint == "" {
		if ep, epErr := warp.RandomWarpEndpoint(useV4, useV6); epErr == nil {
			opts.Endpoint = ep.String()
		}
	}

	logger := slog.New(&tuiSlogHandler{send: m.sendMsg, verbose: m.settings.Verbose})
	m.addLocalLog("INFO", "initializing OryvexW+ engine", fmt.Sprintf("mode=%s  region=%s", m.modeDisplay(), m.country))

	go func() {
		defer close(doneCh)
		// Wait cleanly for any previous tunnel/datastore shutdown before starting.
		if prevDone != nil {
			select {
			case <-prevDone:
			case <-time.After(4 * time.Second):
			case <-tCtx.Done():
				return
			}
		}
		if tCtx.Err() != nil {
			return
		}
		runErr := app.RunWarp(tCtx, logger, opts)
		if gen != m.tunnelGen {
			return
		}
		if runErr != nil && tCtx.Err() == nil {
			m.sendMsg(tunnelErrMsg{err: runErr})
			return
		}
		// RunWarp returns nil once the tunnel is established and serving in background;
		// wait until this tunnel context is canceled before marking it ended.
		<-tCtx.Done()
		if gen == m.tunnelGen {
			m.sendMsg(tunnelEndMsg{})
		}
	}()
}

func (m *tuiModel) stopTunnel(logIt bool) chan struct{} {
	prevDone := m.tunnelDone
	if m.tunnelCancel != nil {
		m.tunnelCancel()
		m.tunnelCancel = nil
		m.tunnelDone = nil
		if logIt {
			m.addLocalLog("INFO", "tunnel disconnected", "")
		}
	}
	if m.sysProxy && sysProxySupported() {
		_ = setSystemProxy(false, "")
		if logIt {
			m.addLocalLog("INFO", "Windows system proxy disabled", "")
		}
	}
	m.state = "disconnected"
	m.stage = 0
	m.endpoint = ""
	m.connectedAt = time.Time{}
	return prevDone
}

func (m *tuiModel) modeDisplay() string {
	switch m.mode {
	case "cfon":
		return "WARP+ → Psiphon"
	case "gool":
		return "WARP-in-WARP (Gool)"
	default:
		return "WARP+ Direct"
	}
}

func (m *tuiModel) filteredCountries() []string {
	q := strings.ToLower(strings.TrimSpace(m.pickerQuery))
	if q == "" {
		return p.Countries
	}
	var out []string
	for _, code := range p.Countries {
		name := strings.ToLower(countryNames[code])
		if strings.Contains(strings.ToLower(code), q) || strings.Contains(name, q) {
			out = append(out, code)
		}
	}
	return out
}

func tickCmd() tea.Cmd {
	return tea.Tick(120*time.Millisecond, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

func (m *tuiModel) Init() tea.Cmd {
	m.startTunnel()
	return tickCmd()
}

func (m *tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case tickMsg:
		if m.state == "scanning" || m.state == "connecting" {
			m.spinIdx = (m.spinIdx + 1) % len(spinnerFrames)
		}
		return m, tickCmd()

	case logMsg:
		m.logs = append(m.logs, tuiLogEntry(msg))
		if len(m.logs) > 300 {
			m.logs = m.logs[len(m.logs)-300:]
		}
		if m.scrollOffset > 0 {
			m.scrollOffset++
		}
		return m, nil

	case stageMsg:
		if m.state != "connected" && m.state != "disconnected" {
			if msg.stage > m.stage {
				m.stage = msg.stage
			}
			if msg.state != "" {
				m.state = msg.state
			}
			if msg.endpoint != "" {
				m.endpoint = msg.endpoint
			}
		}
		return m, nil

	case connectedMsg:
		m.state = "connected"
		m.stage = 4
		m.endpoint = msg.Endpoint
		if msg.Country != "" {
			m.country = msg.Country
		}
		m.connectedAt = time.Now()
		m.lastError = ""
		if m.sysProxy && sysProxySupported() {
			if err := setSystemProxy(true, m.bind); err != nil {
				m.addLocalLog("WARN", "failed to enable Windows system proxy", err.Error())
			} else {
				m.addLocalLog("OK", "Windows system proxy enabled", "socks="+m.bind)
			}
		}
		return m, nil

	case tunnelErrMsg:
		m.state = "error"
		m.stage = 0
		m.lastError = msg.err.Error()
		m.connectedAt = time.Time{}
		if m.sysProxy && sysProxySupported() {
			_ = setSystemProxy(false, "")
		}
		m.addLocalLog("ERR", "tunnel error", msg.err.Error())
		return m, nil

	case tunnelEndMsg:
		if m.state != "error" {
			m.state = "disconnected"
			m.stage = 0
		}
		m.connectedAt = time.Time{}
		return m, nil

	case tea.MouseMsg:
		switch msg.Button {
		case tea.MouseButtonWheelUp:
			m.scrollOffset += 2
		case tea.MouseButtonWheelDown:
			m.scrollOffset -= 2
			if m.scrollOffset < 0 {
				m.scrollOffset = 0
			}
		}
		return m, nil

	case tea.KeyMsg:
		key := msg.String()
		if key == "ctrl+c" {
			m.stopTunnel(false)
			return m, tea.Quit
		}

		if m.settingsOpen && !m.pickerOpen {
			return m.handleSettingsKey(key)
		}

		if m.pickerOpen {
			items := m.filteredCountries()
			switch key {
			case "esc":
				m.pickerOpen = false
				m.pickerQuery = ""
				m.pickerCursor = 0
			case "up", "k":
				if m.pickerCursor > 0 {
					m.pickerCursor--
				}
			case "down", "j":
				if m.pickerCursor < len(items)-1 {
					m.pickerCursor++
				}
			case "enter":
				if len(items) > 0 && m.pickerCursor < len(items) {
					picked := items[m.pickerCursor]
					m.pickerOpen = false
					m.pickerQuery = ""
					m.pickerCursor = 0
					if m.pickerFromSettings {
						m.pickerFromSettings = false
						m.draftSettings.Country = picked
						m.draftSettings.Mode = "cfon"
						return m, nil
					}
					m.settings.Country = picked
					m.settings.Mode = "cfon"
					_ = saveSettings(m.cacheDir, m.settings)
					if picked == m.country && m.mode == "cfon" && (m.state == "connected" || m.state == "connecting" || m.state == "scanning") {
						m.addLocalLog("INFO", "already targeting selected region", "country="+countryLabel(picked))
						return m, nil
					}
					m.country = picked
					m.mode = "cfon"
					m.addLocalLog("INFO", "switched exit region", "country="+countryLabel(m.country))
					m.startTunnel()
				}
			case "backspace":
				if len(m.pickerQuery) > 0 {
					m.pickerQuery = m.pickerQuery[:len(m.pickerQuery)-1]
					m.pickerCursor = 0
				}
			default:
				if len(key) == 1 && ((key[0] >= 'a' && key[0] <= 'z') || (key[0] >= 'A' && key[0] <= 'Z') || key[0] == ' ') {
					m.pickerQuery += key
					m.pickerCursor = 0
				}
			}
			return m, nil
		}

		switch key {
		case "q":
			m.stopTunnel(false)
			return m, tea.Quit
		case " ":
			if m.state == "disconnected" || m.state == "error" {
				m.startTunnel()
			} else {
				m.stopTunnel(true)
			}
		case "r":
			m.addLocalLog("INFO", "reconnecting tunnel...", "")
			m.startTunnel()
		case "o", "tab":
			m.draftSettings = m.settings
			m.draftSettings.Mode = m.mode
			m.draftSettings.Country = m.country
			m.draftSettings.Bind = m.bind
			m.draftSettings.DNS = m.dns
			m.draftSettings.Scan = m.scan
			m.draftSettings.SysProxy = m.sysProxy
			m.settingsBanner = ""
			m.settingsEditing = false
			m.settingsOpen = true
		case "c":
			m.pickerFromSettings = false
			m.pickerOpen = true
			m.pickerQuery = ""
			m.pickerCursor = 0
			for i, code := range p.Countries {
				if code == m.country {
					m.pickerCursor = i
					break
				}
			}
		case "m":
			switch m.mode {
			case "cfon":
				m.mode = "warp"
			case "warp":
				m.mode = "gool"
			default:
				m.mode = "cfon"
			}
			m.addLocalLog("INFO", "switched tunnel mode", "mode="+m.modeDisplay())
			m.startTunnel()
		case "s":
			m.scan = !m.scan
			stateTxt := "OFF"
			if m.scan {
				stateTxt = "ON"
			}
			m.addLocalLog("INFO", "toggled endpoint auto-scan", "scan="+stateTxt)
		case "p":
			if !sysProxySupported() {
				m.addLocalLog("WARN", "system proxy toggle is only supported on Windows", "")
			} else {
				m.sysProxy = !m.sysProxy
				if m.state == "connected" {
					if err := setSystemProxy(m.sysProxy, m.bind); err != nil {
						m.addLocalLog("ERR", "system proxy error", err.Error())
						m.sysProxy = !m.sysProxy
					} else if m.sysProxy {
						m.addLocalLog("OK", "Windows system proxy enabled", "socks="+m.bind)
					} else {
						m.addLocalLog("INFO", "Windows system proxy disabled", "")
					}
				} else {
					st := "OFF"
					if m.sysProxy {
						st = "ON (will activate on connect)"
					}
					m.addLocalLog("INFO", "Windows system proxy preference updated", st)
				}
			}
		case "l":
			m.logs = m.logs[:0]
			m.scrollOffset = 0
		case "up", "k":
			m.scrollOffset++
		case "down", "j":
			if m.scrollOffset > 0 {
				m.scrollOffset--
			}
		case "G", "end":
			m.scrollOffset = 0
		}
	}
	return m, nil
}

func formatUptime(since time.Time) string {
	if since.IsZero() {
		return "00:00:00"
	}
	d := time.Since(since).Truncate(time.Second)
	h := int(d.Hours())
	min := int(d.Minutes()) % 60
	sec := int(d.Seconds()) % 60
	return fmt.Sprintf("%02d:%02d:%02d", h, min, sec)
}

func renderTitledBox(title, rightBadge, content string, width int, borderCol lipgloss.Color) string {
	innerW := width - 2
	if innerW < 10 {
		innerW = 10
	}
	bStyle := lipgloss.NewStyle().Foreground(borderCol)
	tStyled := lipgloss.NewStyle().Foreground(colSubtle).Bold(true).Render(" " + title + " ")
	rStyled := ""
	if rightBadge != "" {
		rStyled = " " + rightBadge + " "
	}
	fillLen := innerW - 1 - lipgloss.Width(tStyled) - lipgloss.Width(rStyled)
	if fillLen < 1 {
		fillLen = 1
	}
	topLine := bStyle.Render("╭─") + tStyled + bStyle.Render(strings.Repeat("─", fillLen)) + rStyled + bStyle.Render("╮")
	botLine := bStyle.Render("╰" + strings.Repeat("─", innerW) + "╯")

	bodyLines := strings.Split(content, "\n")
	var out []string
	out = append(out, topLine)
	for _, ln := range bodyLines {
		pad := innerW - 2 - lipgloss.Width(ln)
		if pad < 0 {
			pad = 0
		}
		out = append(out, bStyle.Render("│")+" "+ln+strings.Repeat(" ", pad)+" "+bStyle.Render("│"))
	}
	out = append(out, botLine)
	return strings.Join(out, "\n")
}

func (m *tuiModel) renderHeader(w int) string {
	brand := lipgloss.NewStyle().
		Foreground(colAccent).Background(colAccentBg).Bold(true).
		Padding(0, 1).
		Render("◈ ORYVEXW+")
	ver := lipgloss.NewStyle().Foreground(colIndigo).Bold(true).Render(" " + resolvedVersion())
	sub := lipgloss.NewStyle().Foreground(colMuted).Render("WARP+ & Psiphon")

	elapsed := ""
	if !m.startedAt.IsZero() && (m.state == "scanning" || m.state == "connecting") {
		elapsed = fmt.Sprintf(" · %ds", int(time.Since(m.startedAt).Seconds()))
	}

	var statusPill string
	switch m.state {
	case "connected":
		statusPill = lipgloss.NewStyle().
			Foreground(colGreen).Background(colGreenBg).Bold(true).Padding(0, 1).
			Render("● CONNECTED  " + formatUptime(m.connectedAt))
	case "scanning":
		statusPill = lipgloss.NewStyle().
			Foreground(colAmber).Background(colAmberBg).Bold(true).Padding(0, 1).
			Render(spinnerFrames[m.spinIdx] + " SCANNING" + elapsed)
	case "connecting":
		statusPill = lipgloss.NewStyle().
			Foreground(colAccent).Background(colAccentBg).Bold(true).Padding(0, 1).
			Render(spinnerFrames[m.spinIdx] + " CONNECTING" + elapsed)
	case "error":
		statusPill = lipgloss.NewStyle().
			Foreground(colRed).Background(colRedBg).Bold(true).Padding(0, 1).
			Render("✕ ERROR")
	default:
		statusPill = lipgloss.NewStyle().
			Foreground(colMuted).Background(colKeyBg).Bold(true).Padding(0, 1).
			Render("○ STANDBY")
	}

	left := brand + ver
	if w >= 72 {
		left += "  " + lipgloss.NewStyle().Foreground(colBorder).Render("│") + "  " + sub
	}
	gap := w - 2 - lipgloss.Width(left) - lipgloss.Width(statusPill)
	if gap < 1 {
		gap = 1
	}
	topRow := " " + left + strings.Repeat(" ", gap) + statusPill

	// Live 4-step pipeline bar
	stepNode := func(idx int, label string) string {
		switch {
		case m.stage > idx || m.state == "connected":
			return lipgloss.NewStyle().Foreground(colGreen).Bold(true).Render("✓ " + label)
		case m.stage == idx && (m.state == "scanning" || m.state == "connecting"):
			return lipgloss.NewStyle().Foreground(colAccent).Bold(true).Render(spinnerFrames[m.spinIdx] + " " + label)
		default:
			return lipgloss.NewStyle().Foreground(colMuted).Render("○ " + label)
		}
	}
	connLine := func(done bool) string {
		if done {
			return lipgloss.NewStyle().Foreground(colGreen).Render(" ━━ ")
		}
		return lipgloss.NewStyle().Foreground(colBorder).Render(" ── ")
	}
	hop3 := "Direct"
	if m.mode == "cfon" {
		hop3 = "Psiphon " + m.country
	} else if m.mode == "gool" {
		hop3 = "WARP-in-WARP"
	}
	pipeline := "  " +
		stepNode(1, "Identity") +
		connLine(m.stage > 1 || m.state == "connected") +
		stepNode(2, "WARP Edge") +
		connLine(m.stage > 2 || m.state == "connected") +
		stepNode(3, hop3) +
		connLine(m.state == "connected") +
		stepNode(4, "Proxy Ready")

	return topRow + "\n" + pipeline
}

func (m *tuiModel) renderCards(w int) string {
	lbl := lipgloss.NewStyle().Foreground(colMuted).Width(11)
	valWhite := lipgloss.NewStyle().Foreground(colText).Bold(true)
	valCyan := lipgloss.NewStyle().Foreground(colAccent).Bold(true)
	valGreen := lipgloss.NewStyle().Foreground(colGreen).Bold(true)
	valMuted := lipgloss.NewStyle().Foreground(colSubtle)

	regionTxt := "Nearest Edge"
	if m.mode == "cfon" {
		regionTxt = countryLabel(m.country)
	}
	edgeTxt := "—"
	if m.endpoint != "" {
		edgeTxt = m.endpoint
	} else if m.state == "scanning" {
		edgeTxt = "scanning clean IPs..."
	}

	leftContent := strings.Join([]string{
		lbl.Render("Mode") + valWhite.Render(m.modeDisplay()),
		lbl.Render("Region") + valCyan.Render(regionTxt),
		lbl.Render("WARP Edge") + valWhite.Render(edgeTxt),
		lbl.Render("Engine") + valMuted.Render(fmt.Sprintf("MTU %d · %s · %ds KA", m.settings.MTU, m.settings.Trick, m.settings.KeepAlive)),
	}, "\n")

	proxyVal := valMuted.Render("socks5://" + m.bind)
	if m.state == "connected" {
		proxyVal = valGreen.Render("socks5://" + m.bind)
	}
	sysProxyVal := valMuted.Render("DISABLED")
	if !sysProxySupported() {
		sysProxyVal = valMuted.Render("Windows only")
	} else if m.sysProxy {
		if m.state == "connected" {
			sysProxyVal = valGreen.Render("ACTIVE (Windows)")
		} else {
			sysProxyVal = lipgloss.NewStyle().Foreground(colAmber).Bold(true).Render("ARMED")
		}
	}

	statusNote := valMuted.Render("Waiting for tunnel")
	if m.state == "connected" {
		statusNote = valGreen.Render("Ready for traffic")
	} else if m.state == "error" {
		statusNote = lipgloss.NewStyle().Foreground(colRed).Render("Press [r] to retry")
	}

	rightContent := strings.Join([]string{
		lbl.Render("SOCKS5") + proxyVal,
		lbl.Render("SysProxy") + sysProxyVal,
		lbl.Render("DNS") + valWhite.Render(m.dns),
		lbl.Render("Status") + statusNote,
	}, "\n")

	leftBorder := colBorder
	rightBorder := colBorder
	if m.state == "connected" {
		leftBorder = colGreen
		rightBorder = colGreen
	} else if m.state == "scanning" || m.state == "connecting" {
		leftBorder = colAccent
	}

	if w < 76 {
		return lipgloss.JoinVertical(lipgloss.Left,
			renderTitledBox("TUNNEL", "", leftContent, w, leftBorder),
			renderTitledBox("LOCAL PROXY", "", rightContent, w, rightBorder),
		)
	}

	halfW := (w - 1) / 2
	rightW := w - 1 - halfW
	return lipgloss.JoinHorizontal(lipgloss.Top,
		renderTitledBox("TUNNEL", "", leftContent, halfW, leftBorder),
		" ",
		renderTitledBox("LOCAL PROXY", "", rightContent, rightW, rightBorder),
	)
}

func (m *tuiModel) renderLogs(w, maxRows int) string {
	if maxRows < 4 {
		maxRows = 4
	}
	innerRows := maxRows - 2
	if innerRows < 1 {
		innerRows = 1
	}

	total := len(m.logs)
	maxScroll := total - innerRows
	if maxScroll < 0 {
		maxScroll = 0
	}
	if m.scrollOffset > maxScroll {
		m.scrollOffset = maxScroll
	}
	end := total - m.scrollOffset
	start := end - innerRows
	if start < 0 {
		start = 0
	}

	scrollTag := lipgloss.NewStyle().Foreground(colGreen).Bold(true).Render("● LIVE")
	if m.scrollOffset > 0 {
		scrollTag = lipgloss.NewStyle().Foreground(colAmber).Bold(true).Render(fmt.Sprintf("↑ +%d", m.scrollOffset))
	}

	maxLineW := w - 4
	var lines []string
	for i := start; i < end; i++ {
		e := m.logs[i]
		ts := lipgloss.NewStyle().Foreground(colMuted).Render(e.Time)
		var lvl string
		switch e.Level {
		case "OK":
			lvl = lipgloss.NewStyle().Foreground(colGreen).Bold(true).Render("OK  ")
		case "WARN":
			lvl = lipgloss.NewStyle().Foreground(colAmber).Bold(true).Render("WARN")
		case "ERR":
			lvl = lipgloss.NewStyle().Foreground(colRed).Bold(true).Render("ERR ")
		default:
			lvl = lipgloss.NewStyle().Foreground(colAccent).Bold(true).Render("INFO")
		}
		msg := lipgloss.NewStyle().Foreground(colText).Render(e.Message)
		line := fmt.Sprintf("%s  %s  %s", ts, lvl, msg)
		if e.Meta != "" {
			line += "  " + lipgloss.NewStyle().Foreground(colMuted).Render(e.Meta)
		}
		if lipgloss.Width(line) > maxLineW && maxLineW > 18 {
			plain := e.Message
			if e.Meta != "" {
				plain += "  " + e.Meta
			}
			avail := maxLineW - 18
			if avail > 4 && len(plain) > avail {
				plain = plain[:avail-1] + "…"
			}
			line = fmt.Sprintf("%s  %s  %s", ts, lvl, lipgloss.NewStyle().Foreground(colText).Render(plain))
		}
		lines = append(lines, line)
	}
	for len(lines) < innerRows {
		lines = append(lines, "")
	}

	return renderTitledBox("ACTIVITY LOG", scrollTag, strings.Join(lines, "\n"), w, colBorder)
}

func (m *tuiModel) renderFooter(w int) string {
	k := func(key, label string) string {
		capStyle := lipgloss.NewStyle().Foreground(colAccent).Background(colKeyBg).Bold(true).Padding(0, 1)
		return capStyle.Render(key) + " " + lipgloss.NewStyle().Foreground(colMuted).Render(label)
	}
	connLabel := "stop"
	if m.state == "disconnected" || m.state == "error" {
		connLabel = "start"
	}
	items := []string{
		k("space", connLabel),
		k("o", "settings"),
		k("c", "country"),
		k("m", "mode"),
		k("s", "scan"),
		k("p", "proxy"),
		k("r", "retry"),
		k("l", "clear"),
		k("q", "quit"),
	}
	return " " + strings.Join(items, " ")
}

func (m *tuiModel) renderCountryPicker(w, h int) string {
	items := m.filteredCountries()
	boxW := 48
	if w-6 < boxW {
		boxW = w - 6
	}
	if boxW < 28 {
		boxW = 28
	}

	title := lipgloss.NewStyle().Foreground(colAccent).Bold(true).Render("◈ SELECT EXIT COUNTRY")
	searchPrompt := lipgloss.NewStyle().Foreground(colMuted).Render("> ") +
		lipgloss.NewStyle().Foreground(colText).Render(m.pickerQuery) +
		lipgloss.NewStyle().Foreground(colAccent).Render("█")
	searchBox := lipgloss.NewStyle().
		Width(boxW - 6).
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colBorderActive).
		Padding(0, 1).
		Render(searchPrompt)

	maxList := h - 12
	if maxList > 14 {
		maxList = 14
	}
	if maxList < 5 {
		maxList = 5
	}

	start := 0
	if m.pickerCursor >= maxList {
		start = m.pickerCursor - maxList + 1
	}
	end := start + maxList
	if end > len(items) {
		end = len(items)
	}

	var rows []string
	if len(items) == 0 {
		rows = append(rows, lipgloss.NewStyle().Foreground(colMuted).Render("  No matching country"))
	} else {
		for i := start; i < end; i++ {
			code := items[i]
			label := fmt.Sprintf("  %-4s %s", code, countryNames[code])
			if code == m.country {
				label += "  ●"
			}
			if i == m.pickerCursor {
				rows = append(rows, lipgloss.NewStyle().
					Width(boxW-4).
					Background(colSelectBg).
					Foreground(colAccent).
					Bold(true).
					Render("▸ "+strings.TrimPrefix(label, "  ")))
			} else {
				rows = append(rows, lipgloss.NewStyle().
					Width(boxW-4).
					Foreground(colText).
					Render(label))
			}
		}
	}

	hint := lipgloss.NewStyle().Foreground(colMuted).Render("↑/↓ move · enter select · esc close")
	modal := lipgloss.NewStyle().
		Width(boxW).
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colBorderActive).
		Padding(1, 2).
		Render(strings.Join([]string{
			title,
			searchBox,
			strings.Join(rows, "\n"),
			"",
			hint,
		}, "\n"))

	return lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, modal)
}

func (m *tuiModel) View() string {
	w := m.width - 2
	h := m.height
	if w < 44 {
		w = 44
	}
	if w > 120 {
		w = 120
	}
	if h < 16 {
		h = 16
	}

	if m.pickerOpen {
		return m.renderCountryPicker(w, h)
	}
	if m.settingsOpen {
		return m.renderSettingsModal(w, h)
	}

	header := m.renderHeader(w)
	cards := m.renderCards(w)
	footer := m.renderFooter(w)

	usedH := lipgloss.Height(header) + lipgloss.Height(cards) + lipgloss.Height(footer) + 2
	logH := h - usedH
	if logH < 5 {
		logH = 5
	}
	logsPanel := m.renderLogs(w, logH)

	return lipgloss.JoinVertical(lipgloss.Left, header, "", cards, logsPanel, footer)
}

func runInteractiveTUI(ctx context.Context, cfg *rootConfig) error {
	var prog *tea.Program
	var progMu sync.Mutex

	model := newTUIModel(ctx, cfg, &prog, &progMu)
	p := tea.NewProgram(model, tea.WithAltScreen(), tea.WithMouseCellMotion())
	progMu.Lock()
	prog = p
	progMu.Unlock()

	go func() {
		<-ctx.Done()
		p.Quit()
	}()

	_, err := p.Run()
	model.stopTunnel(false)
	return err
}
