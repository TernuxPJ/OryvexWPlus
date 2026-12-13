package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"

	"github.com/TernuxPJ/OryvexWPlus/app"
	"github.com/fatih/color"
)

var (
	cCyanBold  = color.New(color.FgHiCyan, color.Bold)
	cBlueBold  = color.New(color.FgHiBlue, color.Bold)
	cGreenBold = color.New(color.FgHiGreen, color.Bold)
	cYellow    = color.New(color.FgHiYellow, color.Bold)
	cRedBold   = color.New(color.FgHiRed, color.Bold)
	cMagenta   = color.New(color.FgHiMagenta)
	cDim       = color.New(color.FgHiBlack)
	cWhiteBold = color.New(color.FgHiWhite, color.Bold)
)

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
	if h.level > slog.LevelDebug && r.Level == slog.LevelError && r.Message == "ping error" {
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
		if strings.Contains(strings.ToLower(r.Message), "successful") ||
			strings.Contains(strings.ToLower(r.Message), "established") ||
			strings.Contains(strings.ToLower(r.Message), "serving") {
			badge = cGreenBold.Sprint("OK  ")
		} else {
			badge = cCyanBold.Sprint("INFO")
		}
	default:
		badge = cMagenta.Sprint("DBG ")
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf(" %s %s %s", ts, badge, r.Message))

	writeAttr := func(a slog.Attr) {
		if a.Key == "" {
			return
		}
		b.WriteString(fmt.Sprintf(" %s%s%s", cDim.Sprint(a.Key), cDim.Sprint("="), a.Value.String()))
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

func printBanner(ver, mode, country, bind string, scan bool) {
	out := color.Output
	fmt.Fprintln(out)
	cCyanBold.Fprintln(out, "  ╔══════════════════════════════════════════════════════════════╗")
	cCyanBold.Fprintln(out, "  ║   ___                                 __        __   _       ║")
	cCyanBold.Fprintln(out, "  ║  / _ \\ _ __ _   ___   _______  __    \\ \\      / / _| |_     ║")
	cCyanBold.Fprintln(out, "  ║ | | | | '__| | | \\ \\ / / _ \\ \\/ /     \\ \\ /\\ / / |_   _|    ║")
	cCyanBold.Fprintln(out, "  ║ | |_| | |  | |_| |\\ V /  __/>  <       \\ V  V /    |_|      ║")
	cCyanBold.Fprintln(out, "  ║  \\___/|_|   \\__, | \\_/ \\___/_/\\_\\       \\_/\\_/              ║")
	cCyanBold.Fprintln(out, "  ║             |___/                                            ║")
	cCyanBold.Fprintln(out, "  ╚══════════════════════════════════════════════════════════════╝")
	fmt.Fprintf(out, "  %s %s  %s  %s\n",
		cWhiteBold.Sprint("OryvexW+"),
		cBlueBold.Sprint(ver),
		cDim.Sprint("•"),
		cDim.Sprint("WARP+ & Psiphon Anti-Censorship Engine"),
	)
	fmt.Fprintln(out, cDim.Sprint("  ──────────────────────────────────────────────────────────────"))

	scanBadge := cDim.Sprint("off")
	if scan {
		scanBadge = cGreenBold.Sprint("auto-scan + failover")
	}
	fmt.Fprintf(out, "  %-12s %s", cDim.Sprint("Mode"), cWhiteBold.Sprint(mode))
	if country != "" {
		fmt.Fprintf(out, "  %s  %-10s %s", cDim.Sprint("|"), cDim.Sprint("Region"), cCyanBold.Sprint(country))
	}
	fmt.Fprintln(out)
	fmt.Fprintf(out, "  %-12s %s  %s  %-10s %s\n",
		cDim.Sprint("Local Bind"), cWhiteBold.Sprint(bind),
		cDim.Sprint("|"), cDim.Sprint("Scanner"), scanBadge,
	)
	fmt.Fprintln(out, cDim.Sprint("  ──────────────────────────────────────────────────────────────"))
	fmt.Fprintln(out)
}

func printConnectedCard(info app.ConnectedInfo) {
	out := color.Output
	fmt.Fprintln(out)
	cGreenBold.Fprintln(out, "  ╔══════════════════════════════════════════════════════════════╗")
	cGreenBold.Fprintln(out, "  ║                    ✓  ORYVEXW+ CONNECTED                     ║")
	cGreenBold.Fprintln(out, "  ╚══════════════════════════════════════════════════════════════╝")
	fmt.Fprintf(out, "  %-14s %s\n", cDim.Sprint("Mode:"), cWhiteBold.Sprint(info.Mode))
	if info.Country != "" {
		fmt.Fprintf(out, "  %-14s %s\n", cDim.Sprint("Exit Region:"), cCyanBold.Sprint(info.Country))
	}
	if info.Endpoint != "" {
		fmt.Fprintf(out, "  %-14s %s\n", cDim.Sprint("WARP Edge:"), cWhiteBold.Sprint(info.Endpoint))
	}
	fmt.Fprintf(out, "  %-14s %s\n", cDim.Sprint("SOCKS5 Proxy:"), cGreenBold.Sprintf("socks5://%s", info.Bind.String()))
	if info.HasHTTP {
		fmt.Fprintf(out, "  %-14s %s\n", cDim.Sprint("HTTP Proxy:"), cGreenBold.Sprintf("http://%s", info.Bind.String()))
	}
	fmt.Fprintln(out, cDim.Sprint("  ──────────────────────────────────────────────────────────────"))
	fmt.Fprintf(out, "  %s\n\n", cDim.Sprint("Press Ctrl+C to disconnect and exit."))
}
