package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path"
	"time"

	"github.com/TernuxPJ/OryvexWPlus/app"
	p "github.com/TernuxPJ/OryvexWPlus/psiphon"
	"github.com/TernuxPJ/OryvexWPlus/warp"
	"github.com/TernuxPJ/OryvexWPlus/wiresocks"
	"github.com/adrg/xdg"
	"github.com/mattn/go-isatty"
	"github.com/peterbourgon/ff/v4"
	"github.com/peterbourgon/ff/v4/ffval"
)

type rootConfig struct {
	flags   *ff.FlagSet
	command *ff.Command

	verbose  bool
	v4       bool
	v6       bool
	bind     string
	endpoint string
	key      string
	dns      string
	gool     bool
	psiphon  bool
	country  string
	scan     bool
	rtt      time.Duration
	cacheDir string
	fwmark   uint32
	reserved string
	wgConf   string
	testUrl  string
	config   string
	tui            bool
	sysProxy       bool
	mtu            int
	keepAlive      int
	trick          string
	rounds         int
	psiphonTimeout int
	noWatchdog     bool
}

func newRootCmd() *rootConfig {
	var cfg rootConfig
	cfg.flags = ff.NewFlagSet(appName)
	cfg.flags.AddFlag(ff.FlagConfig{
		ShortName: 'v',
		LongName:  "verbose",
		Value:     ffval.NewValueDefault(&cfg.verbose, false),
		Usage:     "enable verbose debug logging",
		NoDefault: true,
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		ShortName: '4',
		Value:     ffval.NewValueDefault(&cfg.v4, false),
		Usage:     "only use IPv4 WARP endpoints",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		ShortName: '6',
		Value:     ffval.NewValueDefault(&cfg.v6, false),
		Usage:     "only use IPv6 WARP endpoints",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		ShortName: 'b',
		LongName:  "bind",
		Value:     ffval.NewValueDefault(&cfg.bind, "127.0.0.1:8086"),
		Usage:     "local proxy bind address (SOCKS5 / HTTP)",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		ShortName: 'e',
		LongName:  "endpoint",
		Value:     ffval.NewValueDefault(&cfg.endpoint, ""),
		Usage:     "custom WARP endpoint (ip:port)",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		ShortName: 'k',
		LongName:  "key",
		Value:     ffval.NewValueDefault(&cfg.key, ""),
		Usage:     "WARP+ license key (optional)",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		LongName: "dns",
		Value:    ffval.NewValueDefault(&cfg.dns, "1.1.1.1"),
		Usage:    "DNS resolver address inside tunnel",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		LongName: "gool",
		Value:    ffval.NewValueDefault(&cfg.gool, false),
		Usage:    "enable WARP-in-WARP (gool) mode",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		LongName: "cfon",
		Value:    ffval.NewValueDefault(&cfg.psiphon, false),
		Usage:    "enable Psiphon over WARP mode (defaults to DE / Germany)",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		LongName: "country",
		Value:    ffval.NewEnum(&cfg.country, p.Countries...),
		Usage:    "Psiphon exit country code",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		LongName: "scan",
		Value:    ffval.NewValueDefault(&cfg.scan, false),
		Usage:    "auto-scan clean WARP endpoints with automatic failover",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		LongName: "rtt",
		Value:    ffval.NewValueDefault(&cfg.rtt, 1000*time.Millisecond),
		Usage:    "maximum acceptable RTT during endpoint scan",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		LongName: "cache-dir",
		Value:    ffval.NewValueDefault(&cfg.cacheDir, ""),
		Usage:    "directory for WARP identity and Psiphon cache",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		LongName: "fwmark",
		Value:    ffval.NewValueDefault(&cfg.fwmark, 0x0),
		Usage:    "Linux firewall mark for TUN routing",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		LongName: "reserved",
		Value:    ffval.NewValueDefault(&cfg.reserved, ""),
		Usage:    "override WireGuard reserved bytes (e.g. 1,2,3)",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		LongName: "wgconf",
		Value:    ffval.NewValueDefault(&cfg.wgConf, ""),
		Usage:    "path to custom WireGuard .conf file",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		LongName: "test-url",
		Value:    ffval.NewValueDefault(&cfg.testUrl, "http://cp.cloudflare.com/generate_204"),
		Usage:    "primary URL for tunnel connectivity check",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		ShortName: 'c',
		LongName:  "config",
		Value:     ffval.NewValueDefault(&cfg.config, ""),
		Usage:     "path to JSON config file",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		LongName: "tui",
		Value:    ffval.NewValueDefault(&cfg.tui, false),
		Usage:    "launch interactive full-screen TUI dashboard",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		LongName: "sys-proxy",
		Value:    ffval.NewValueDefault(&cfg.sysProxy, false),
		Usage:    "auto-enable Windows system SOCKS5 proxy while connected",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		LongName: "mtu",
		Value:    ffval.NewValueDefault(&cfg.mtu, 1280),
		Usage:    "WireGuard MTU (1220-1420, default 1280)",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		LongName: "keepalive",
		Value:    ffval.NewValueDefault(&cfg.keepAlive, 5),
		Usage:    "WireGuard persistent keepalive seconds (default 5)",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		LongName: "trick",
		Value:    ffval.NewValueDefault(&cfg.trick, "auto"),
		Usage:    "DPI bypass trick: auto, t1, t2, or t0",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		LongName: "rounds",
		Value:    ffval.NewValueDefault(&cfg.rounds, 5),
		Usage:    "max endpoint scan & failover rounds (default 5)",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		LongName: "psiphon-timeout",
		Value:    ffval.NewValueDefault(&cfg.psiphonTimeout, 90),
		Usage:    "Psiphon handshake timeout in seconds (default 90)",
	})
	cfg.flags.AddFlag(ff.FlagConfig{
		LongName: "no-watchdog",
		Value:    ffval.NewValueDefault(&cfg.noWatchdog, false),
		Usage:    "disable background 25s tunnel health watchdog",
	})
	cfg.command = &ff.Command{
		Name:      appName,
		ShortHelp: "OryvexW+ — WARP+ & Psiphon Anti-Censorship Proxy Engine",
		Flags:     cfg.flags,
		Exec:      cfg.exec,
	}
	return &cfg
}

func (c *rootConfig) exec(ctx context.Context, args []string) error {
	l := newOryvexLogger(c.verbose)

	if c.psiphon && c.gool {
		fatal(l, errors.New("can't use --cfon and --gool at the same time"))
	}

	if c.v4 && c.v6 {
		fatal(l, errors.New("can't force -4 and -6 at the same time"))
	}

	if !c.v4 && !c.v6 {
		c.v4, c.v6 = true, true
	}

	// If launched with zero tunnel flags, default to Psiphon (DE) + Auto-Scan.
	if !c.psiphon && !c.gool && c.wgConf == "" && c.endpoint == "" && !c.scan {
		c.psiphon = true
		if c.country == "" {
			c.country = "DE"
		}
		c.scan = true
	}

	isTTY := isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd())
	if c.tui && isTTY {
		return runInteractiveTUI(ctx, c)
	}

	bindAddrPort, err := netip.ParseAddrPort(c.bind)
	if err != nil {
		fatal(l, fmt.Errorf("invalid bind address: %w", err))
	}

	dnsAddr, err := netip.ParseAddr(c.dns)
	if err != nil {
		fatal(l, fmt.Errorf("invalid DNS address: %w", err))
	}

	modeLabel := "WARP+"
	regionLabel := ""
	switch {
	case c.wgConf != "":
		modeLabel = "Custom WireGuard"
	case c.psiphon:
		modeLabel = "WARP+ -> Psiphon"
		regionLabel = c.country
	case c.gool:
		modeLabel = "WARP-in-WARP (Gool)"
	}

	printBanner(resolvedVersion(), modeLabel, regionLabel, c.bind, c.scan)

	opts := app.WarpOptions{
		Bind:            bindAddrPort,
		Endpoint:        c.endpoint,
		License:         c.key,
		DnsAddr:         dnsAddr,
		Gool:            c.gool,
		FwMark:          c.fwmark,
		WireguardConfig: c.wgConf,
		Reserved:        c.reserved,
		TestURL:         c.testUrl,
		MTU:             c.mtu,
		KeepAlive:       c.keepAlive,
		Trick:           c.trick,
		MaxRounds:       c.rounds,
		Watchdog:        !c.noWatchdog,
		PsiphonTimeout:  c.psiphonTimeout,
		OnConnected: func(info app.ConnectedInfo) {
			if c.sysProxy && sysProxySupported() {
				if spErr := setSystemProxy(true, info.Bind.String()); spErr != nil {
					l.Warn("failed to enable Windows system proxy", "err", spErr)
				} else {
					l.Info("Windows system proxy enabled", "socks", info.Bind.String())
				}
			}
			printConnectedCard(info)
		},
	}

	switch {
	case c.cacheDir != "":
		opts.CacheDir = c.cacheDir
	case xdg.CacheHome != "":
		opts.CacheDir = path.Join(xdg.CacheHome, appName)
	case os.Getenv("HOME") != "":
		opts.CacheDir = path.Join(os.Getenv("HOME"), ".cache", appName)
	default:
		opts.CacheDir = "oryvexwplus_cache"
	}

	if c.psiphon {
		l.Info("Psiphon mode enabled", "country", c.country)
		opts.Psiphon = &app.PsiphonOptions{Country: c.country}
	}

	if c.scan {
		l.Info("scanner mode enabled", "max-rtt", c.rtt)
		opts.Scan = &wiresocks.ScanOptions{V4: c.v4, V6: c.v6, MaxRTT: c.rtt}
	}

	if opts.Endpoint == "" {
		addrPort, err := warp.RandomWarpEndpoint(c.v4, c.v6)
		if err != nil {
			fatal(l, err)
		}
		opts.Endpoint = addrPort.String()
	}

	errCh := make(chan error, 1)
	go func() {
		if err := app.RunWarp(ctx, l, opts); err != nil {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		fatal(l, err)
	case <-ctx.Done():
		if c.sysProxy && sysProxySupported() {
			_ = setSystemProxy(false, "")
			l.Info("Windows system proxy disabled")
		}
		l.Info("shutting down OryvexW+...")
	}

	return nil
}
