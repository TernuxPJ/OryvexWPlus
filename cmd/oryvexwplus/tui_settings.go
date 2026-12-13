package main

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type settingKind int

const (
	kindToggle settingKind = iota
	kindCycle
	kindText
	kindCountry
)

type settingField struct {
	id    string
	label string
	desc  string
	kind  settingKind
	get   func(*UserSettings) string
	cycle func(*UserSettings)
	set   func(*UserSettings, string)
}

var settingsTabNames = []string{
	"CORE & ROUTING",
	"SCANNER & EDGE",
	"ANTI-DPI & ENGINE",
}

func cycleString(cur string, vals []string) string {
	for i, v := range vals {
		if v == cur {
			return vals[(i+1)%len(vals)]
		}
	}
	return vals[0]
}

func cycleInt(cur int, vals []int) int {
	for i, v := range vals {
		if v == cur {
			return vals[(i+1)%len(vals)]
		}
	}
	return vals[0]
}

func settingsFieldsForTab(tab int) []settingField {
	switch tab {
	case 0:
		return []settingField{
			{
				id: "mode", label: "Tunnel Mode", kind: kindCycle,
				desc: "WARP+ -> Psiphon (country exit), WARP+ Direct (lowest latency), or WARP-in-WARP (double hop).",
				get: func(s *UserSettings) string {
					switch s.Mode {
					case "cfon":
						return "WARP+ → Psiphon"
					case "gool":
						return "WARP-in-WARP (Gool)"
					default:
						return "WARP+ Direct"
					}
				},
				cycle: func(s *UserSettings) {
					s.Mode = cycleString(s.Mode, []string{"cfon", "warp", "gool"})
				},
			},
			{
				id: "country", label: "Exit Country", kind: kindCountry,
				desc: "Psiphon egress region (press Enter to open searchable 31-country picker).",
				get:  func(s *UserSettings) string { return countryLabel(s.Country) },
			},
			{
				id: "bind", label: "Local Bind", kind: kindText,
				desc: "Local SOCKS5 listen address (use 0.0.0.0:8086 to share across LAN).",
				get:  func(s *UserSettings) string { return s.Bind },
				set:  func(s *UserSettings, v string) { if strings.TrimSpace(v) != "" { s.Bind = strings.TrimSpace(v) } },
			},
			{
				id: "dns", label: "DNS Resolver", kind: kindText,
				desc: "DNS server inside the WireGuard tunnel (e.g. 1.1.1.1, 8.8.8.8, 9.9.9.9).",
				get:  func(s *UserSettings) string { return s.DNS },
				set:  func(s *UserSettings, v string) { if strings.TrimSpace(v) != "" { s.DNS = strings.TrimSpace(v) } },
			},
			{
				id: "sysproxy", label: "Win System Proxy", kind: kindToggle,
				desc: "Automatically configure Windows Internet Settings SOCKS5 proxy while connected.",
				get: func(s *UserSettings) string {
					if !sysProxySupported() {
						return "N/A (Windows only)"
					}
					if s.SysProxy {
						return "ON"
					}
					return "OFF"
				},
				cycle: func(s *UserSettings) {
					if sysProxySupported() {
						s.SysProxy = !s.SysProxy
					}
				},
			},
			{
				id: "key", label: "WARP+ License Key", kind: kindText,
				desc: "Optional Cloudflare WARP+ license key (leave empty for free unlimited WARP).",
				get: func(s *UserSettings) string {
					if s.Key == "" {
						return "(none)"
					}
					return s.Key
				},
				set: func(s *UserSettings, v string) { s.Key = strings.TrimSpace(v) },
			},
		}
	case 1:
		return []settingField{
			{
				id: "scan", label: "Auto-Scan Clean IP", kind: kindToggle,
				desc: "Scan Cloudflare ranges before connecting to pick the cleanest low-RTT endpoint.",
				get: func(s *UserSettings) string {
					if s.Scan {
						return "ON"
					}
					return "OFF"
				},
				cycle: func(s *UserSettings) { s.Scan = !s.Scan },
			},
			{
				id: "ipver", label: "IP Version", kind: kindCycle,
				desc: "Restrict WARP endpoints to IPv4 only, IPv6 only, or Dual-Stack.",
				get: func(s *UserSettings) string {
					switch s.IPVersion {
					case "v4":
						return "IPv4 Only (-4)"
					case "v6":
						return "IPv6 Only (-6)"
					default:
						return "IPv4 + IPv6 (Dual)"
					}
				},
				cycle: func(s *UserSettings) {
					s.IPVersion = cycleString(s.IPVersion, []string{"dual", "v4", "v6"})
				},
			},
			{
				id: "rtt", label: "Max Scan RTT", kind: kindCycle,
				desc: "Maximum acceptable WireGuard ping latency during clean-IP scanning.",
				get:  func(s *UserSettings) string { return fmt.Sprintf("%dms", s.MaxRTTMs) },
				cycle: func(s *UserSettings) {
					s.MaxRTTMs = cycleInt(s.MaxRTTMs, []int{500, 800, 1000, 1500, 2500})
				},
			},
			{
				id: "endpoint", label: "Custom Endpoint", kind: kindText,
				desc: "Manual WARP ip:port (e.g. 162.159.195.1:2408). Leave blank for auto-scan.",
				get: func(s *UserSettings) string {
					if s.Endpoint == "" {
						return "(auto)"
					}
					return s.Endpoint
				},
				set: func(s *UserSettings, v string) { s.Endpoint = strings.TrimSpace(v) },
			},
			{
				id: "rounds", label: "Failover Rounds", kind: kindCycle,
				desc: "Number of automatic re-scan & reconnect rounds before reporting an error.",
				get:  func(s *UserSettings) string { return fmt.Sprintf("%d rounds", s.MaxRounds) },
				cycle: func(s *UserSettings) {
					s.MaxRounds = cycleInt(s.MaxRounds, []int{2, 3, 5, 8, 10})
				},
			},
			{
				id: "testurl", label: "Connectivity URL", kind: kindText,
				desc: "HTTP 204 probe URL used to verify WARP tunnel health before launching Psiphon.",
				get:  func(s *UserSettings) string { return s.TestURL },
				set:  func(s *UserSettings, v string) { if strings.TrimSpace(v) != "" { s.TestURL = strings.TrimSpace(v) } },
			},
		}
	default:
		return []settingField{
			{
				id: "mtu", label: "WireGuard MTU", kind: kindCycle,
				desc: "1280 is safest against fragmentation & TCP resets; try 1220 on strict mobile networks.",
				get:  func(s *UserSettings) string { return fmt.Sprintf("%d bytes", s.MTU) },
				cycle: func(s *UserSettings) {
					s.MTU = cycleInt(s.MTU, []int{1220, 1280, 1330, 1380, 1420})
				},
			},
			{
				id: "trick", label: "DPI Bypass Trick", kind: kindCycle,
				desc: "Packet noise strategy: Auto tries t1 -> t2 -> t0; t1/t2 inject anti-DPI padding.",
				get: func(s *UserSettings) string {
					switch s.Trick {
					case "t1":
						return "t1 (Noise + Delay)"
					case "t2":
						return "t2 (Aggressive Noise)"
					case "t0":
						return "t0 (Standard WG)"
					default:
						return "Auto (t1 → t2 → t0)"
					}
				},
				cycle: func(s *UserSettings) {
					s.Trick = cycleString(s.Trick, []string{"auto", "t1", "t2", "t0"})
				},
			},
			{
				id: "keepalive", label: "Keepalive Interval", kind: kindCycle,
				desc: "WireGuard PersistentKeepalive interval to keep NAT & DPI sessions alive.",
				get:  func(s *UserSettings) string { return fmt.Sprintf("%ds", s.KeepAlive) },
				cycle: func(s *UserSettings) {
					s.KeepAlive = cycleInt(s.KeepAlive, []int{3, 5, 10, 15, 25})
				},
			},
			{
				id: "watchdog", label: "Health Watchdog", kind: kindToggle,
				desc: "Background 25s keepalive probe that alerts if the active WARP edge degrades.",
				get: func(s *UserSettings) string {
					if s.Watchdog {
						return "ON (25s probe)"
					}
					return "OFF"
				},
				cycle: func(s *UserSettings) { s.Watchdog = !s.Watchdog },
			},
			{
				id: "ptimeout", label: "Psiphon Timeout", kind: kindCycle,
				desc: "Maximum seconds allowed for Psiphon handshake before retrying.",
				get:  func(s *UserSettings) string { return fmt.Sprintf("%ds", s.PsiphonTimeout) },
				cycle: func(s *UserSettings) {
					s.PsiphonTimeout = cycleInt(s.PsiphonTimeout, []int{45, 60, 90, 120})
				},
			},
			{
				id: "verbose", label: "Verbose Logs", kind: kindToggle,
				desc: "Show detailed scanner pings and low-level vtun TCP warnings in Activity Log.",
				get: func(s *UserSettings) string {
					if s.Verbose {
						return "ON (debug)"
					}
					return "OFF (clean)"
				},
				cycle: func(s *UserSettings) { s.Verbose = !s.Verbose },
			},
		}
	}
}

func (m *tuiModel) handleSettingsKey(key string) (tea.Model, tea.Cmd) {
	fields := settingsFieldsForTab(m.settingsTab)

	// Inline text input mode
	if m.settingsEditing {
		switch key {
		case "esc":
			m.settingsEditing = false
			m.settingsEditBuf = ""
		case "enter":
			if m.settingsCursor < len(fields) && fields[m.settingsCursor].set != nil {
				fields[m.settingsCursor].set(&m.draftSettings, m.settingsEditBuf)
			}
			m.settingsEditing = false
			m.settingsEditBuf = ""
		case "backspace":
			if len(m.settingsEditBuf) > 0 {
				m.settingsEditBuf = m.settingsEditBuf[:len(m.settingsEditBuf)-1]
			}
		default:
			if len(key) == 1 && key[0] >= 32 && key[0] <= 126 {
				m.settingsEditBuf += key
			}
		}
		return m, nil
	}

	switch key {
	case "esc":
		m.settingsOpen = false
	case "tab", "right", "l":
		m.settingsTab = (m.settingsTab + 1) % len(settingsTabNames)
		m.settingsCursor = 0
	case "shift+tab", "left", "h":
		m.settingsTab = (m.settingsTab + len(settingsTabNames) - 1) % len(settingsTabNames)
		m.settingsCursor = 0
	case "up", "k":
		if m.settingsCursor > 0 {
			m.settingsCursor--
		}
	case "down", "j":
		if m.settingsCursor < len(fields)-1 {
			m.settingsCursor++
		}
	case "enter", " ":
		if m.settingsCursor < len(fields) {
			f := fields[m.settingsCursor]
			switch f.kind {
			case kindToggle, kindCycle:
				f.cycle(&m.draftSettings)
			case kindCountry:
				m.pickerFromSettings = true
				m.pickerOpen = true
				m.pickerQuery = ""
				m.pickerCursor = 0
			case kindText:
				cur := f.get(&m.draftSettings)
				if cur == "(none)" || cur == "(auto)" {
					cur = ""
				}
				m.settingsEditing = true
				m.settingsEditBuf = cur
			}
		}
	case "1":
		m.draftSettings = presetIranAntiDPI(m.draftSettings)
		m.settingsBanner = "Applied Preset: Iran Anti-DPI Pro"
	case "2":
		m.draftSettings = presetLowLatency(m.draftSettings)
		m.settingsBanner = "Applied Preset: Low-Latency Direct"
	case "3":
		m.draftSettings = presetDoubleHop(m.draftSettings)
		m.settingsBanner = "Applied Preset: Double-Hop Gool"
	case "x":
		m.draftSettings = defaultSettings()
		m.settingsBanner = "Reset all settings to defaults"
	case "ctrl+s", "w":
		m.applyAndSaveSettings(m.draftSettings)
		m.settingsOpen = false
		m.settingsBanner = ""
		m.startTunnel()
	}
	return m, nil
}

func (m *tuiModel) renderSettingsModal(w, h int) string {
	boxW := 76
	if w-4 < boxW {
		boxW = w - 4
	}
	if boxW < 46 {
		boxW = 46
	}
	innerW := boxW - 4

	// Header + Preset chips
	title := lipgloss.NewStyle().Foreground(colAccent).Bold(true).Render("◈ ORYVEXW+ PRO SETTINGS")
	savedHint := lipgloss.NewStyle().Foreground(colMuted).Render("settings.json")
	hGap := innerW - lipgloss.Width(title) - lipgloss.Width(savedHint)
	if hGap < 1 {
		hGap = 1
	}
	headerLine := title + strings.Repeat(" ", hGap) + savedHint

	// Tabs row
	var tabs []string
	for i, name := range settingsTabNames {
		if i == m.settingsTab {
			tabs = append(tabs, lipgloss.NewStyle().
				Foreground(colAccent).Background(colAccentBg).Bold(true).Padding(0, 1).
				Render(name))
		} else {
			tabs = append(tabs, lipgloss.NewStyle().
				Foreground(colMuted).Padding(0, 1).
				Render(name))
		}
	}
	tabRow := strings.Join(tabs, " ")
	divider := lipgloss.NewStyle().Foreground(colBorder).Render(strings.Repeat("─", innerW))

	// Settings rows
	fields := settingsFieldsForTab(m.settingsTab)
	var rows []string
	for i, f := range fields {
		val := f.get(&m.draftSettings)
		isSelected := i == m.settingsCursor
		if isSelected && m.settingsEditing {
			val = m.settingsEditBuf + "█"
		}

		lblW := 22
		if innerW < 54 {
			lblW = 18
		}
		valW := innerW - lblW - 4
		if valW < 10 {
			valW = 10
		}
		if len(val) > valW {
			val = val[:valW-1] + "…"
		}

		if isSelected {
			prefix := "▸ "
			lblStr := lipgloss.NewStyle().Width(lblW).Foreground(colAccent).Bold(true).Render(f.label)
			valColor := colText
			if m.settingsEditing {
				valColor = colAmber
			} else if val == "ON" || strings.HasPrefix(val, "ON ") {
				valColor = colGreen
			}
			valStr := lipgloss.NewStyle().Foreground(valColor).Bold(true).Render(val)
			rowText := prefix + lblStr + "  " + valStr
			pad := innerW - lipgloss.Width(rowText)
			if pad < 0 {
				pad = 0
			}
			rows = append(rows, lipgloss.NewStyle().Background(colSelectBg).Render(rowText+strings.Repeat(" ", pad)))
		} else {
			lblStr := lipgloss.NewStyle().Width(lblW).Foreground(colSubtle).Render(f.label)
			valColor := colText
			if val == "OFF" || strings.HasPrefix(val, "OFF ") || val == "(none)" || val == "(auto)" {
				valColor = colMuted
			} else if val == "ON" || strings.HasPrefix(val, "ON ") {
				valColor = colGreen
			}
			valStr := lipgloss.NewStyle().Foreground(valColor).Render(val)
			rows = append(rows, "  "+lblStr+"  "+valStr)
		}
	}

	// Description & preset feedback
	desc := ""
	if m.settingsCursor < len(fields) {
		desc = fields[m.settingsCursor].desc
	}
	if m.settingsBanner != "" {
		desc = "✓ " + m.settingsBanner
	}
	descStyle := lipgloss.NewStyle().Foreground(colMuted).Width(innerW)
	if m.settingsBanner != "" {
		descStyle = lipgloss.NewStyle().Foreground(colGreen).Width(innerW)
	}

	// Presets strip
	pChip := func(k, name string) string {
		return lipgloss.NewStyle().Foreground(colIndigo).Background(colKeyBg).Bold(true).Padding(0, 1).Render(k) +
			" " + lipgloss.NewStyle().Foreground(colSubtle).Render(name)
	}
	presetsRow := lipgloss.NewStyle().Foreground(colMuted).Render("Presets: ") +
		pChip("1", "Iran Anti-DPI") + "  " +
		pChip("2", "Low-Latency") + "  " +
		pChip("3", "Double-Hop")

	// Footer hints
	k := func(key, lbl string) string {
		return lipgloss.NewStyle().Foreground(colAccent).Background(colKeyBg).Bold(true).Padding(0, 1).Render(key) +
			" " + lipgloss.NewStyle().Foreground(colMuted).Render(lbl)
	}
	var footerRow string
	if m.settingsEditing {
		footerRow = k("enter", "confirm") + "  " + k("esc", "cancel edit")
	} else {
		footerRow = k("tab/←→", "tabs") + "  " + k("enter", "edit/toggle") + "  " + k("w", "save & reconnect") + "  " + k("x", "reset") + "  " + k("esc", "close")
	}

	body := strings.Join([]string{
		headerLine,
		tabRow,
		divider,
		strings.Join(rows, "\n"),
		divider,
		descStyle.Render(desc),
		presetsRow,
		footerRow,
	}, "\n")

	modal := lipgloss.NewStyle().
		Width(boxW).
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colBorderActive).
		Padding(1, 1).
		Render(body)

	return lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, modal)
}
