package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/TernuxPJ/OryvexWPlus/app"
	"github.com/fatih/color"
)

var (
	cCyanBold  = color.New(color.FgHiCyan, color.Bold)
	cCyan      = color.New(color.FgCyan)
	cBlueBold  = color.New(color.FgHiBlue, color.Bold)
	cGreenBold = color.New(color.FgHiGreen, color.Bold)
	cYellow    = color.New(color.FgHiYellow, color.Bold)
	cRedBold   = color.New(color.FgHiRed, color.Bold)
	cMagenta   = color.New(color.FgHiMagenta)
	cDim       = color.New(color.FgHiBlack)
	cWhiteBold = color.New(color.FgHiWhite, color.Bold)
)

const cliWidth = 66

var cliCountryNames = map[string]string{
	"DE": "Germany", "US": "United States", "NL": "Netherlands", "GB": "United Kingdom",
	"FR": "France", "FI": "Finland", "SE": "Sweden", "CH": "Switzerland",
	"AT": "Austria", "CA": "Canada", "JP": "Japan", "SG": "Singapore",
	"AU": "Australia", "BE": "Belgium", "ES": "Spain", "IT": "Italy",
	"NO": "Norway", "PL": "Poland", "RO": "Romania", "CZ": "Czechia",
	"DK": "Denmark", "IE": "Ireland", "IN": "India", "PT": "Portugal",
}

func formatRegion(code string) string {
	if code == "" {
		return "Nearest Edge"
	}
	if name, ok := cliCountryNames[code]; ok {
		return fmt.Sprintf("%s (%s)", code, name)
	}
	return code
}

// OryvexHandler renders clean, color-coded terminal logs with Windows ANSI support.
type OryvexHandler struct {
	mu    *sync.Mutex
	w     io.Writer
	level slog.Level
	attrs []slog.Attr
}

func newOryvexLogger(verbose bool) *slog.Logger {
	lvl := slog.LevelInfo
	if verbose {
		lvl = slog.LevelDebug
	}
	return slog.New(&OryvexHandler{
		mu:    &sync.Mutex{},
		w:     color.Output,
		level: lvl,
	})
}

func (h *OryvexHandler) Enabled(_ context.Context, lvl slog.Level) bool {
	return lvl >= h.level
}

func (h *OryvexHandler) Handle(_ context.Context, r slog.Record) error {
	if h.level > slog.LevelDebug {
		if r.Level == slog.LevelError && r.Message == "ping error" {
			return nil
		}
		if r.Level == slog.LevelWarn && (strings.Contains(r.Message, "connection reset by peer") ||
			strings.Contains(r.Message, "wsarecv:") ||
			strings.Contains(r.Message, "use of closed network connection")) {
			return nil
		}
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	ts := cDim.Sprint(r.Time.Format("15:04:05"))
	var badge string
	switch {
	case r.Level >= slog.LevelError:
		badge = cRedBold.Sprint("ERR ")
	case r.Level >= slog.LevelWarn:
		badge = cYellow.Sprint("WARN")
	case r.Level >= slog.LevelInfo:
		msgLower := strings.ToLower(r.Message)
		if strings.Contains(msgLower, "successful") ||
			strings.Contains(msgLower, "established") ||
			strings.Contains(msgLower, "connected") ||
			strings.Contains(msgLower, "recovered") ||
			strings.Contains(msgLower, "serving") ||
			strings.Contains(msgLower, "migrated") {
			badge = cGreenBold.Sprint("OK  ")
		} else {
			badge = cCyanBold.Sprint("INFO")
		}
	default:
		badge = cMagenta.Sprint("DBG ")
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("  %s  %s  %s", ts, badge, r.Message))

	writeAttr := func(a slog.Attr) {
		if a.Key == "" {
			return
		}
		b.WriteString(fmt.Sprintf("  %s%s%s", cDim.Sprint(a.Key), cDim.Sprint("="), cDim.Sprint(a.Value.String())))
	}
	for _, a := range h.attrs {
		writeAttr(a)
	}
	r.Attrs(func(a slog.Attr) bool {
		writeAttr(a)
		return true
	})
	b.WriteByte('\n')

	_, err := io.WriteString(h.w, b.String())
	return err
}

func (h *OryvexHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	merged := make([]slog.Attr, 0, len(h.attrs)+len(attrs))
	merged = append(merged, h.attrs...)
	merged = append(merged, attrs...)
	return &OryvexHandler{
		mu:    h.mu,
		w:     h.w,
		level: h.level,
		attrs: merged,
	}
}

func (h *OryvexHandler) WithGroup(_ string) slog.Handler {
	return h
}

func padCenter(s string, width int) string {
	n := utf8.RuneCountInString(s)
	if n >= width {
		return s
	}
	left := (width - n) / 2
	right := width - n - left
	return strings.Repeat(" ", left) + s + strings.Repeat(" ", right)
}

func padRight(s string, width int) string {
	n := utf8.RuneCountInString(s)
	if n >= width {
		return s
	}
	return s + strings.Repeat(" ", width-n)
}

func printBoxRow(out io.Writer, border *color.Color, leftPlain, leftStyled, rightPlain, rightStyled string) {
	gap := cliWidth - 4 - utf8.RuneCountInString(leftPlain) - utf8.RuneCountInString(rightPlain)
	if gap < 2 {
		gap = 2
	}
	fmt.Fprintf(out, "  %s  %s%s%s  %s\n",
		border.Sprint("│"),
		leftStyled,
		strings.Repeat(" ", gap),
		rightStyled,
		border.Sprint("│"),
	)
}

func printBanner(ver, mode, country, bind string, scan bool, mtu int, trick string, keepAlive int, sysProxy bool) {
	out := color.Output
	top := "  ╭" + strings.Repeat("─", cliWidth) + "╮"
	mid := "  ├" + strings.Repeat("─", cliWidth) + "┤"
	bot := "  ╰" + strings.Repeat("─", cliWidth) + "╯"

	fmt.Fprintln(out)
	cCyanBold.Fprintln(out, top)

	brandPlain := fmt.Sprintf("◈ ORYVEXW+  %s", ver)
	brandStyled := cCyanBold.Sprint("◈ ORYVEXW+") + "  " + cBlueBold.Sprint(ver)
	tagPlain := "WARP+ & Psiphon Anti-Censorship"
	tagStyled := cDim.Sprint(tagPlain)
	printBoxRow(out, cCyanBold, brandPlain, brandStyled, tagPlain, tagStyled)

	cDim.Fprintln(out, mid)

	// Row 1: Mode & Region
	regStr := formatRegion(country)
	l1Plain := fmt.Sprintf("%-8s %s", "Mode", mode)
	l1Styled := cDim.Sprint(padRight("Mode", 8)) + " " + cWhiteBold.Sprint(mode)
	r1Plain := fmt.Sprintf("%-8s %s", "Region", regStr)
	r1Styled := cDim.Sprint(padRight("Region", 8)) + " " + cCyanBold.Sprint(regStr)
	printBoxRow(out, cDim, l1Plain, l1Styled, r1Plain, r1Styled)

	// Row 2: Bind & Scanner
	scanTxt := "off"
	scanStyled := cDim.Sprint(scanTxt)
	if scan {
		scanTxt = "auto-scan + failover"
		scanStyled = cGreenBold.Sprint(scanTxt)
	}
	l2Plain := fmt.Sprintf("%-8s %s", "Bind", bind)
	l2Styled := cDim.Sprint(padRight("Bind", 8)) + " " + cWhiteBold.Sprint(bind)
	r2Plain := fmt.Sprintf("%-8s %s", "Scanner", scanTxt)
	r2Styled := cDim.Sprint(padRight("Scanner", 8)) + " " + scanStyled
	printBoxRow(out, cDim, l2Plain, l2Styled, r2Plain, r2Styled)

	// Row 3: Engine & System Proxy
	engTxt := fmt.Sprintf("MTU %d · %s · %ds KA", mtu, trick, keepAlive)
	spTxt := "off (--sys-proxy)"
	spStyled := cDim.Sprint(spTxt)
	if sysProxy {
		spTxt = "auto-enable (Win)"
		spStyled = cGreenBold.Sprint(spTxt)
	}
	l3Plain := fmt.Sprintf("%-8s %s", "Engine", engTxt)
	l3Styled := cDim.Sprint(padRight("Engine", 8)) + " " + cDim.Sprint(engTxt)
	r3Plain := fmt.Sprintf("%-8s %s", "Proxy", spTxt)
	r3Styled := cDim.Sprint(padRight("Proxy", 8)) + " " + spStyled
	printBoxRow(out, cDim, l3Plain, l3Styled, r3Plain, r3Styled)

	cDim.Fprintln(out, bot)
	fmt.Fprintln(out)
}

func printConnectedCard(info app.ConnectedInfo) {
	out := color.Output
	top := "  ╭" + strings.Repeat("─", cliWidth) + "╮"
	mid := "  ├" + strings.Repeat("─", cliWidth) + "┤"
	bot := "  ╰" + strings.Repeat("─", cliWidth) + "╯"

	fmt.Fprintln(out)
	cGreenBold.Fprintln(out, top)
	fmt.Fprintf(out, "  %s%s%s\n",
		cGreenBold.Sprint("│"),
		cGreenBold.Sprint(padCenter("●  ORYVEXW+ TUNNEL CONNECTED", cliWidth)),
		cGreenBold.Sprint("│"),
	)
	cGreenBold.Fprintln(out, mid)

	printRow := func(label, val string, valColor *color.Color) {
		lbl := padRight(label, 14)
		used := 2 + 14 + 1 + utf8.RuneCountInString(val)
		pad := cliWidth - used
		if pad < 0 {
			pad = 0
		}
		fmt.Fprintf(out, "  %s  %s %s%s%s\n",
			cGreenBold.Sprint("│"),
			cDim.Sprint(lbl),
			valColor.Sprint(val),
			strings.Repeat(" ", pad),
			cGreenBold.Sprint("│"),
		)
	}

	printRow("Mode", info.Mode, cWhiteBold)
	if info.Country != "" {
		printRow("Exit Region", formatRegion(info.Country), cCyanBold)
	}
	if info.Endpoint != "" {
		printRow("WARP Edge", info.Endpoint, cWhiteBold)
	}
	printRow("SOCKS5 Proxy", "socks5://"+info.Bind.String(), cGreenBold)
	if info.HasHTTP {
		printRow("HTTP Proxy", "http://"+info.Bind.String(), cGreenBold)
	}
	cGreenBold.Fprintln(out, bot)
	fmt.Fprintf(out, "  %s\n\n", cDim.Sprint("Ready for traffic. Press Ctrl+C to disconnect and exit."))
}
