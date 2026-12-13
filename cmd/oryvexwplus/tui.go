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
	colBorder       = lipgloss.Color("#2A3447")
	colBorderActive = lipgloss.Color("#00D4FF")
	colAccent       = lipgloss.Color("#00D4FF")
	colIndigo       = lipgloss.Color("#818CF8")
	colGreen        = lipgloss.Color("#22C55E")
	colAmber        = lipgloss.Color("#F59E0B")
	colRed          = lipgloss.Color("#EF4444")
	colText         = lipgloss.Color("#E2E8F0")
	colMuted        = lipgloss.Color("#64748B")
	colSubtle       = lipgloss.Color("#94A3B8")
	colSelectBg     = lipgloss.Color("#162338")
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
	stateHintMsg string
)

type tuiSlogHandler struct {
	send  func(tea.Msg)
	attrs []slog.Attr
}

func (h *tuiSlogHandler) Enabled(_ context.Context, lvl slog.Level) bool {
	return lvl >= slog.LevelInfo
}

func (h *tuiSlogHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Level == slog.LevelError && r.Message == "ping error" {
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
			strings.Contains(low, "serving") ||
			strings.Contains(low, "migrated") {
			lvl = "OK"
		}
	}

	var parts []string
	for _, a := range h.attrs {
		if a.Key != "" {
			parts = append(parts, fmt.Sprintf("%s=%s", a.Key, a.Value.String()))
		}
	}
	r.Attrs(func(a slog.Attr) bool {
		if a.Key != "" {
			parts = append(parts, fmt.Sprintf("%s=%s", a.Key, a.Value.String()))
		}
		return true
	})

	low := strings.ToLower(r.Message)
	if strings.Contains(low, "scanner mode") || strings.Contains(low, "retrying with a fresh endpoint scan") {
		h.send(stateHintMsg("scanning"))
	} else if strings.Contains(low, "connecting to warp") || strings.Contains(low, "starting psiphon") {
		h.send(stateHintMsg("connecting"))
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
	return &tuiSlogHandler{send: h.send, attrs: merged}
}

func (h *tuiSlogHandler) WithGroup(_ string) slog.Handler { return h }

type tuiModel struct {
	ctx        context.Context
	cfg        *rootConfig
	cacheDir   string
	progMu     *sync.Mutex
	prog       **tea.Program

	width  int
	height int

	state       string // disconnected, scanning, connecting, connected, error
	mode        string // cfon, warp, gool
	country     string
	bind        string
	dns         string
	scan        bool
	sysProxy    bool
	endpoint    string
	lastError   string
	connectedAt time.Time
	spinIdx     int

	logs         []tuiLogEntry
	scrollOffset int // 0 = pinned to bottom (live)

	pickerOpen   bool
	pickerQuery  string
	pickerCursor int

	tunnelCancel context.CancelFunc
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

	mode := "cfon"
	if cfg.gool {
		mode = "gool"
	} else if !cfg.psiphon && cfg.endpoint != "" {
		mode = "warp"
	}
	country := cfg.country
	if country == "" {
		country = "DE"
	}
	bind := cfg.bind
	if bind == "" {
		bind = "127.0.0.1:8086"
	}
	dns := cfg.dns
	if dns == "" {
		dns = "1.1.1.1"
	}

	return &tuiModel{
		ctx:      ctx,
		cfg:      cfg,
		cacheDir: cacheDir,
		progMu:   progMu,
		prog:     progPtr,
		width:    96,
		height:   28,
		state:    "disconnected",
		mode:     mode,
		country:  country,
		bind:     bind,
		dns:      dns,
		scan:     cfg.scan || (!cfg.psiphon && !cfg.gool && cfg.endpoint == ""),
		logs:     make([]tuiLogEntry, 0, 200),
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

func (m *tuiModel) startTunnel() {
	m.stopTunnel(false)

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
	m.tunnelCancel = cancel
	m.tunnelGen++
	gen := m.tunnelGen

	m.endpoint = ""
	m.lastError = ""
	m.connectedAt = time.Time{}
	if m.scan {
		m.state = "scanning"
	} else {
		m.state = "connecting"
	}

	opts := app.WarpOptions{
		Bind:            bindAddrPort,
		Endpoint:        m.cfg.endpoint,
		License:         m.cfg.key,
		DnsAddr:         dnsAddr,
		Gool:            m.mode == "gool",
		FwMark:          m.cfg.fwmark,
		WireguardConfig: m.cfg.wgConf,
		Reserved:        m.cfg.reserved,
		TestURL:         m.cfg.testUrl,
		CacheDir:        m.cacheDir,
		OnConnected: func(info app.ConnectedInfo) {
			m.sendMsg(connectedMsg(info))
		},
	}
	if m.mode == "cfon" {
		opts.Psiphon = &app.PsiphonOptions{Country: m.country}
	}
	if m.scan {
		opts.Scan = &wiresocks.ScanOptions{V4: m.cfg.v4, V6: m.cfg.v6, MaxRTT: m.cfg.rtt}
	}
	if opts.Endpoint == "" {
		if ep, epErr := warp.RandomWarpEndpoint(m.cfg.v4, m.cfg.v6); epErr == nil {
			opts.Endpoint = ep.String()
		}
	}

	logger := slog.New(&tuiSlogHandler{send: m.sendMsg})
	m.addLocalLog("INFO", "initializing OryvexW+ engine", fmt.Sprintf("mode=%s  region=%s", m.modeDisplay(), m.country))

	go func() {
		runErr := app.RunWarp(tCtx, logger, opts)
		if gen != m.tunnelGen {
			return
		}
		if runErr != nil && tCtx.Err() == nil {
			m.sendMsg(tunnelErrMsg{err: runErr})
			return
		}
		m.sendMsg(tunnelEndMsg{})
	}()
}

func (m *tuiModel) stopTunnel(logIt bool) {
	if m.tunnelCancel != nil {
		m.tunnelCancel()
		m.tunnelCancel = nil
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
	m.endpoint = ""
	m.connectedAt = time.Time{}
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

	case stateHintMsg:
		if m.state != "connected" && m.state != "disconnected" {
			m.state = string(msg)
		}
		return m, nil

	case connectedMsg:
		m.state = "connected"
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

		// Country picker modal input handling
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
					m.country = items[m.pickerCursor]
					m.mode = "cfon"
					m.pickerOpen = false
					m.pickerQuery = ""
					m.pickerCursor = 0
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
		case "c":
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

func (m *tuiModel) renderHeader(w int) string {
	brand := lipgloss.NewStyle().Foreground(colAccent).Bold(true).Render("◈ ORYVEXW+")
	ver := lipgloss.NewStyle().Foreground(colIndigo).Bold(true).Render(resolvedVersion())
	sub := lipgloss.NewStyle().Foreground(colMuted).Render("WARP+ & Psiphon Anti-Censorship")

	var statusPill string
	switch m.state {
	case "connected":
		statusPill = lipgloss.NewStyle().
			Foreground(colGreen).Bold(true).
			Render("● CONNECTED  " + formatUptime(m.connectedAt))
	case "scanning":
		statusPill = lipgloss.NewStyle().
			Foreground(colAmber).Bold(true).
			Render(spinnerFrames[m.spinIdx] + " SCANNING CLEAN IP")
	case "connecting":
		statusPill = lipgloss.NewStyle().
			Foreground(colAccent).Bold(true).
			Render(spinnerFrames[m.spinIdx] + " CONNECTING")
	case "error":
		statusPill = lipgloss.NewStyle().
			Foreground(colRed).Bold(true).
			Render("✕ CONNECTION ERROR")
	default:
		statusPill = lipgloss.NewStyle().
			Foreground(colMuted).Bold(true).
			Render("○ STANDBY")
	}

	left := brand + " " + ver
	if w >= 72 {
		left += "  " + lipgloss.NewStyle().Foreground(colBorder).Render("│") + "  " + sub
	}
	gap := w - 4 - lipgloss.Width(left) - lipgloss.Width(statusPill)
	if gap < 1 {
		gap = 1
	}

	borderCol := colBorder
	if m.state == "connected" {
		borderCol = colGreen
	} else if m.state == "scanning" || m.state == "connecting" {
		borderCol = colAccent
	} else if m.state == "error" {
		borderCol = colRed
	}

	return lipgloss.NewStyle().
		Width(w - 2).
		Border(lipgloss.RoundedBorder()).
		BorderForeground(borderCol).
		Padding(0, 1).
		Render(left + strings.Repeat(" ", gap) + statusPill)
}

func (m *tuiModel) renderCards(w int) string {
	lbl := lipgloss.NewStyle().Foreground(colMuted).Width(10)
	valWhite := lipgloss.NewStyle().Foreground(colText).Bold(true)
	valCyan := lipgloss.NewStyle().Foreground(colAccent).Bold(true)
	valGreen := lipgloss.NewStyle().Foreground(colGreen).Bold(true)
	valMuted := lipgloss.NewStyle().Foreground(colSubtle)
	titleStyle := lipgloss.NewStyle().Foreground(colSubtle).Bold(true)

	regionTxt := "Nearest Edge"
	if m.mode == "cfon" {
		regionTxt = countryLabel(m.country)
	}
	edgeTxt := "—"
	if m.endpoint != "" {
		edgeTxt = m.endpoint
	} else if m.state == "scanning" {
		edgeTxt = "scanning..."
	}
	scanTxt := valMuted.Render("OFF")
	if m.scan {
		scanTxt = valGreen.Render("ON (auto-failover)")
	}

	leftContent := strings.Join([]string{
		titleStyle.Render("TUNNEL"),
		lbl.Render("Mode") + valWhite.Render(m.modeDisplay()),
		lbl.Render("Region") + valCyan.Render(regionTxt),
		lbl.Render("WARP Edge") + valWhite.Render(edgeTxt),
		lbl.Render("Scanner") + scanTxt,
	}, "\n")

	proxyVal := valMuted.Render("socks5://" + m.bind)
	if m.state == "connected" {
		proxyVal = valGreen.Render("socks5://" + m.bind)
	}
	sysProxyVal := valMuted.Render("DISABLED")
	if !sysProxySupported() {
		sysProxyVal = valMuted.Render("N/A (Windows only)")
	} else if m.sysProxy {
		if m.state == "connected" {
			sysProxyVal = valGreen.Render("ACTIVE (Windows)")
		} else {
			sysProxyVal = lipgloss.NewStyle().Foreground(colAmber).Bold(true).Render("ARMED")
		}
	}

	rightContent := strings.Join([]string{
		titleStyle.Render("LOCAL PROXY"),
		lbl.Render("SOCKS5") + proxyVal,
		lbl.Render("SysProxy") + sysProxyVal,
		lbl.Render("DNS") + valWhite.Render(m.dns),
		lbl.Render("Status") + func() string {
			if m.state == "connected" {
				return valGreen.Render("Ready for traffic")
			}
			if m.lastError != "" {
				return lipgloss.NewStyle().Foreground(colRed).Render("Press [r] to retry")
			}
			return valMuted.Render("Waiting for tunnel")
		}(),
	}, "\n")

	if w < 76 {
		cardStyle := lipgloss.NewStyle().
			Width(w - 2).
			Border(lipgloss.RoundedBorder()).
			BorderForeground(colBorder).
			Padding(0, 1)
		return lipgloss.JoinVertical(lipgloss.Left, cardStyle.Render(leftContent), cardStyle.Render(rightContent))
	}

	halfW := (w - 5) / 2
	rightW := (w - 5) - halfW
	leftCard := lipgloss.NewStyle().
		Width(halfW).
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colBorder).
		Padding(0, 1).
		Render(leftContent)
	rightCard := lipgloss.NewStyle().
		Width(rightW).
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colBorder).
		Padding(0, 1).
		Render(rightContent)

	return lipgloss.JoinHorizontal(lipgloss.Top, leftCard, " ", rightCard)
}

func (m *tuiModel) renderLogs(w, maxRows int) string {
	if maxRows < 4 {
		maxRows = 4
	}
	innerRows := maxRows - 3 // border + title line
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

	scrollTag := lipgloss.NewStyle().Foreground(colGreen).Render("● LIVE")
	if m.scrollOffset > 0 {
		scrollTag = lipgloss.NewStyle().Foreground(colAmber).Render(fmt.Sprintf("↑ +%d", m.scrollOffset))
	}
	headerLeft := lipgloss.NewStyle().Foreground(colSubtle).Bold(true).Render("ACTIVITY")
	headerGap := (w - 6) - lipgloss.Width(headerLeft) - lipgloss.Width(scrollTag)
	if headerGap < 1 {
		headerGap = 1
	}
	lines := []string{headerLeft + strings.Repeat(" ", headerGap) + scrollTag}

	maxLineW := w - 6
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
		if lipgloss.Width(line) > maxLineW && maxLineW > 12 {
			// Truncate raw message gracefully for narrow windows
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
	for len(lines) < innerRows+1 {
		lines = append(lines, "")
	}

	return lipgloss.NewStyle().
		Width(w - 2).
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colBorder).
		Padding(0, 1).
		Render(strings.Join(lines, "\n"))
}

func (m *tuiModel) renderFooter(w int) string {
	k := func(key, label string) string {
		return lipgloss.NewStyle().Foreground(colAccent).Bold(true).Render(key) +
			" " + lipgloss.NewStyle().Foreground(colMuted).Render(label)
	}
	connLabel := "stop"
	if m.state == "disconnected" || m.state == "error" {
		connLabel = "connect"
	}
	items := []string{
		k("space", connLabel),
		k("c", "country"),
		k("m", "mode"),
		k("s", "scan"),
		k("p", "sys-proxy"),
		k("r", "reconnect"),
		k("l", "clear"),
		k("q", "quit"),
	}
	sep := lipgloss.NewStyle().Foreground(colBorder).Render(" · ")
	bar := strings.Join(items, sep)
	return lipgloss.NewStyle().Width(w).Padding(0, 1).Render(bar)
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
	w := m.width
	h := m.height
	if w < 40 {
		w = 40
	}
	if h < 14 {
		h = 14
	}

	if m.pickerOpen {
		return m.renderCountryPicker(w, h)
	}

	header := m.renderHeader(w)
	cards := m.renderCards(w)
	footer := m.renderFooter(w)

	usedH := lipgloss.Height(header) + lipgloss.Height(cards) + lipgloss.Height(footer) + 1
	logH := h - usedH
	if logH < 5 {
		logH = 5
	}
	logsPanel := m.renderLogs(w, logH)

	return lipgloss.JoinVertical(lipgloss.Left, header, cards, logsPanel, footer)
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
