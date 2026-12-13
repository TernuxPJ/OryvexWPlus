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

const boxInnerWidth = 66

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
	// Keep noisy per-IP scanner errors at debug level so the CLI stays crisp and readable.
	if h.level > slog.LevelDebug {
		if r.Level == slog.LevelError && r.Message == "ping error" {
			return nil
		}
		if r.Level == slog.LevelWarn && (strings.Contains(r.Message, "connection reset by peer") || strings.Contains(r.Message, "wsarecv:") || strings.Contains(r.Message, "use of closed network connection")) {
			return nil
		}
	}
	if false {
		return nil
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
		b.WriteString(fmt.Sprintf("  %s%s%s", cDim.Sprint(a.Key), cDim.Sprint("="), a.Value.String()))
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

func printBanner(ver, mode, country, bind string, scan bool) {
	out := color.Output
	borderTop := "  ╭" + strings.Repeat("─", boxInnerWidth) + "╮"
	borderMid := "  ├" + strings.Repeat("─", boxInnerWidth) + "┤"
	borderBot := "  ╰" + strings.Repeat("─", boxInnerWidth) + "╯"

	logoLines := []string{
		`  ___   ____ __   __ __     __ _____ __  __  __        __   _  `,
		` / _ \ |  _ \\ \ / / \ \   / /| ____|\ \/ /  \ \      / / _| |_`,
		`| | | || |_) |\ V /   \ \ / / |  _|   \  /    \ \ /\ / / |_   _|`,
		`| |_| ||  _ <  | |     \ V /  | |___  /  \     \ V  V /    |_| `,
		` \___/ |_| \_\ |_|      \_/   |_____|/_/\_\     \_/\_/         `,
	}

	fmt.Fprintln(out)
	cCyanBold.Fprintln(out, borderTop)
	for _, line := range logoLines {
		fmt.Fprintf(out, "  %s%s%s\n",
			cCyanBold.Sprint("│"),
			cCyanBold.Sprint(padCenter(line, boxInnerWidth)),
			cCyanBold.Sprint("│"),
		)
	}

	// Subtitle bar inside the card
	subPlain := fmt.Sprintf("OryvexW+ %s  •  WARP+ & Psiphon Anti-Censorship", ver)
	subPad := boxInnerWidth - utf8.RuneCountInString(subPlain)
	if subPad < 0 {
		subPad = 0
	}
	subLeft := subPad / 2
	subRight := subPad - subLeft
	cDim.Fprintln(out, borderMid)
	fmt.Fprintf(out, "  %s%s%s %s  %s  %s%s%s\n",
		cDim.Sprint("│"),
		strings.Repeat(" ", subLeft),
		cWhiteBold.Sprint("OryvexW+"),
		cBlueBold.Sprint(ver),
		cDim.Sprint("•"),
		cDim.Sprint("WARP+ & Psiphon Anti-Censorship"),
		strings.Repeat(" ", subRight),
		cDim.Sprint("│"),
	)
	cDim.Fprintln(out, borderMid)

	// Row 1: Mode & Region
	regionVal := "Auto"
	if country != "" {
		regionVal = country
	}
	row1LeftPlain := fmt.Sprintf("  %-8s %s", "Mode", mode)
	row1RightPlain := fmt.Sprintf("%-8s %s", "Region", regionVal)
	row1Gap := boxInnerWidth - utf8.RuneCountInString(row1LeftPlain) - utf8.RuneCountInString(row1RightPlain) - 2
	if row1Gap < 2 {
		row1Gap = 2
	}
	fmt.Fprintf(out, "  %s  %s %s%s%s %s  %s\n",
		cDim.Sprint("│"),
		cDim.Sprint(padRight("Mode", 8)),
		cWhiteBold.Sprint(mode),
		strings.Repeat(" ", row1Gap),
		cDim.Sprint(padRight("Region", 8)),
		cCyanBold.Sprint(regionVal),
		cDim.Sprint("│"),
	)

	// Row 2: Bind & Scanner
	scanText := "off"
	scanStyled := cDim.Sprint(scanText)
	if scan {
		scanText = "auto-scan + failover"
		scanStyled = cGreenBold.Sprint(scanText)
	}
	row2LeftPlain := fmt.Sprintf("  %-8s %s", "Bind", bind)
	row2RightPlain := fmt.Sprintf("%-8s %s", "Scanner", scanText)
	row2Gap := boxInnerWidth - utf8.RuneCountInString(row2LeftPlain) - utf8.RuneCountInString(row2RightPlain) - 2
	if row2Gap < 2 {
		row2Gap = 2
	}
	fmt.Fprintf(out, "  %s  %s %s%s%s %s  %s\n",
		cDim.Sprint("│"),
		cDim.Sprint(padRight("Bind", 8)),
		cWhiteBold.Sprint(bind),
		strings.Repeat(" ", row2Gap),
		cDim.Sprint(padRight("Scanner", 8)),
		scanStyled,
		cDim.Sprint("│"),
	)

	cDim.Fprintln(out, borderBot)
	fmt.Fprintln(out)
}

func printConnectedCard(info app.ConnectedInfo) {
	out := color.Output
	borderTop := "  ╭" + strings.Repeat("─", boxInnerWidth) + "╮"
	borderMid := "  ├" + strings.Repeat("─", boxInnerWidth) + "┤"
	borderBot := "  ╰" + strings.Repeat("─", boxInnerWidth) + "╯"

	fmt.Fprintln(out)
	cGreenBold.Fprintln(out, borderTop)
	fmt.Fprintf(out, "  %s%s%s\n",
		cGreenBold.Sprint("│"),
		cGreenBold.Sprint(padCenter("●  ORYVEXW+ TUNNEL CONNECTED", boxInnerWidth)),
		cGreenBold.Sprint("│"),
	)
	cGreenBold.Fprintln(out, borderMid)

	printRow := func(label, val string, valColor *color.Color) {
		lbl := padRight(label, 14)
		used := 2 + 14 + 1 + utf8.RuneCountInString(val)
		pad := boxInnerWidth - used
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
		printRow("Exit Region", info.Country, cCyanBold)
	}
	if info.Endpoint != "" {
		printRow("WARP Edge", info.Endpoint, cWhiteBold)
	}
	printRow("SOCKS5 Proxy", "socks5://"+info.Bind.String(), cGreenBold)
	if info.HasHTTP {
		printRow("HTTP Proxy", "http://"+info.Bind.String(), cGreenBold)
	}
	cGreenBold.Fprintln(out, borderBot)
	fmt.Fprintf(out, "  %s\n\n", cDim.Sprint("Press Ctrl+C to disconnect and exit."))
}
