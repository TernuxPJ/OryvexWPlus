package app

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"path"
	"time"

	"github.com/TernuxPJ/OryvexWPlus/iputils"
	"github.com/TernuxPJ/OryvexWPlus/psiphon"
	"github.com/TernuxPJ/OryvexWPlus/warp"
	"github.com/TernuxPJ/OryvexWPlus/wireguard/device"
	"github.com/TernuxPJ/OryvexWPlus/wireguard/tun"
	"github.com/TernuxPJ/OryvexWPlus/wireguard/tun/netstack"
	"github.com/TernuxPJ/OryvexWPlus/wiresocks"
)

const singleMTU = 1280 // safe WireGuard MTU to avoid fragmentation & TCP resets
const doubleMTU = 1280 // minimum mtu for IPv6, may cause frag reassembly somewhere

type ConnectedInfo struct {
	Mode     string
	Endpoint string
	Bind     netip.AddrPort
	Country  string
	HasHTTP  bool
}

type WarpOptions struct {
	Bind            netip.AddrPort
	Endpoint        string
	License         string
	DnsAddr         netip.Addr
	Psiphon         *PsiphonOptions
	Gool            bool
	Scan            *wiresocks.ScanOptions
	CacheDir        string
	FwMark          uint32
	WireguardConfig string
	Reserved        string
	TestURL         string
	MTU             int
	KeepAlive       int
	Trick           string // "auto", "t1", "t2", "t0"
	MaxRounds       int
	Watchdog        bool
	PsiphonTimeout  int
	Proxy           string
	OnConnected     func(ConnectedInfo)
}

type PsiphonOptions struct {
	Country string
}

func RunWarp(ctx context.Context, l *slog.Logger, opts WarpOptions) error {
	if opts.WireguardConfig != "" {
		return runWireguard(ctx, l, opts)
	}

	if opts.Psiphon != nil && opts.Gool {
		return errors.New("can't use psiphon and gool at the same time")
	}

	if opts.Psiphon != nil && opts.Psiphon.Country == "" {
		opts.Psiphon.Country = "DE"
	}

	maxRounds := 1
	if opts.Scan != nil {
		if opts.MaxRounds > 0 {
			maxRounds = opts.MaxRounds
		} else {
			maxRounds = 5
		}
	}

	var lastErr error
	for round := 1; round <= maxRounds; round++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		sessionCtx, sessionCancel := context.WithCancel(ctx)
		stalled := make(chan struct{}, 1)
		onStall := func() {
			select {
			case stalled <- struct{}{}:
			default:
			}
			sessionCancel()
		}

		endpoints := []string{opts.Endpoint}
		if opts.Scan != nil {
			if round > 1 {
				l.Warn("retrying with a fresh endpoint scan", "round", round)
			}
			ident, err := loadOrCreateIdentity(ctx, l, opts, "primary")
			if err != nil {
				l.Error("couldn't load primary warp identity")
				return err
			}

			scanOpts := *opts.Scan
			scanOpts.PrivateKey = ident.PrivateKey
			scanOpts.PublicKey = ident.Config.Peers[0].PublicKey

			res, err := wiresocks.RunScan(ctx, l, scanOpts)
			if err != nil {
				lastErr = err
				continue
			}

			l.Debug("scan results", "endpoints", res)
			endpoints = make([]string, len(res))
			for i := 0; i < len(res); i++ {
				endpoints[i] = res[i].AddrPort.String()
			}
		}

		l.Info("clean WARP endpoints ready", "count", len(endpoints), "primary", endpoints[0])

		switch {
		case opts.Psiphon != nil:
			l.Info("launching WARP+ -> Psiphon pipeline", "region", opts.Psiphon.Country)
			lastErr = runWarpWithPsiphon(sessionCtx, l, opts, endpoints, onStall)
		case opts.Gool:
			l.Info("starting WARP-in-WARP (gool) tunnel")
			lastErr = runWarpInWarp(sessionCtx, l, opts, endpoints)
		default:
			l.Info("starting WARP+ tunnel")
			lastErr = runWarp(sessionCtx, l, opts, endpoints, onStall)
		}

		if lastErr == nil {
			// Monitor for watchdog stall signal; if triggered, seamlessly re-enter failover loop.
			go func() {
				select {
				case <-stalled:
					if ctx.Err() == nil {
						_ = RunWarp(ctx, l, opts)
					}
				case <-ctx.Done():
					sessionCancel()
				}
			}()
			return nil
		}
		sessionCancel()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(1500 * time.Millisecond):
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		l.Warn("connection round failed", "round", round, "err", lastErr)
	}

	return lastErr
}

// connectFirstWorkingEndpoint iterates through candidate endpoints and DPI tricks,
// cleanly closing any failed WireGuard/netstack device before trying the next.
func connectFirstWorkingEndpoint(
	ctx context.Context,
	l *slog.Logger,
	ident *warp.Identity,
	opts WarpOptions,
	endpoints []string,
) (*netstack.Net, *device.Device, string, error) {
	tricks := []string{"t1", "t2", "t0"}
	switch opts.Trick {
	case "t1", "t2", "t0":
		tricks = []string{opts.Trick}
	}
	var lastErr error

	for idx, ep := range endpoints {
		if ctx.Err() != nil {
			return nil, nil, "", ctx.Err()
		}
		conf := generateWireguardConfig(ident)
		mtu := opts.MTU
		if mtu < 1200 || mtu > 1500 {
			mtu = singleMTU
		}
		conf.Interface.MTU = mtu
		conf.Interface.DNS = []netip.Addr{opts.DnsAddr}

		for i, peer := range conf.Peers {
			peer.Endpoint = ep
			peer.Trick = true
			ka := opts.KeepAlive
			if ka <= 0 {
				ka = 5
			}
			peer.KeepAlive = ka

			if opts.Reserved != "" {
				r, err := wiresocks.ParseReserved(opts.Reserved)
				if err != nil {
					return nil, nil, "", err
				}
				peer.Reserved = r
			}
			conf.Peers[i] = peer
		}

		for _, t := range tricks {
			if ctx.Err() != nil {
				return nil, nil, "", ctx.Err()
			}
			l.Info("connecting WARP edge", "endpoint", ep, "try", fmt.Sprintf("%d/%d", idx+1, len(endpoints)), "trick", t)

			tunDev, tnet, err := netstack.CreateNetTUN(conf.Interface.Addresses, conf.Interface.DNS, conf.Interface.MTU)
			if err != nil {
				lastErr = err
				continue
			}

			dev, err := establishWireguard(ctx, l, &conf, tunDev, opts.FwMark, t)
			if err != nil {
				_ = tunDev.Close()
				lastErr = err
				l.Warn("handshake failed, trying next", "endpoint", ep, "trick", t, "err", err)
				continue
			}

			if err := usermodeTunTest(ctx, l, tnet, opts.TestURL); err != nil {
				dev.BindClose()
				dev.Close()
				lastErr = err
				l.Warn("WARP edge test failed, rotating", "endpoint", ep, "trick", t)
				continue
			}

			return tnet, dev, ep, nil
		}
	}

	if lastErr == nil {
		lastErr = errors.New("no working WARP endpoint found")
	}
	return nil, nil, "", lastErr
}


// attachDeviceCleanup ensures WireGuard sockets close cleanly when ctx is canceled.
func attachDeviceCleanup(ctx context.Context, dev *device.Device) {
	if dev == nil {
		return
	}
	go func() {
		<-ctx.Done()
		dev.BindClose()
		dev.Close()
	}()
}

// watchTunnelHealth periodically checks WARP connectivity and cancels sessionCancel after
// 3 consecutive failures so RunWarp can automatically re-scan and heal the tunnel.
func watchTunnelHealth(ctx context.Context, l *slog.Logger, tnet *netstack.Net, testURL string, onStall func()) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	silentLog := slog.New(slog.DiscardHandler)
	consecutiveFails := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			err := usermodeTunTest(probeCtx, silentLog, tnet, testURL)
			cancel()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				consecutiveFails++
				l.Warn("keepalive probe missed", "misses", fmt.Sprintf("%d/3", consecutiveFails))
				if consecutiveFails >= 3 {
					l.Warn("tunnel stalled — auto-healing with fresh endpoint...")
					onStall()
					return
				}
			} else {
				if consecutiveFails > 0 {
					l.Info("tunnel health recovered")
				}
				consecutiveFails = 0
			}
		}
	}
}

func runWireguard(ctx context.Context, l *slog.Logger, opts WarpOptions) error {
	conf, err := wiresocks.ParseConfig(opts.WireguardConfig)
	if err != nil {
		return err
	}

	conf.Interface.MTU = singleMTU
	conf.Interface.DNS = []netip.Addr{opts.DnsAddr}

	for i, peer := range conf.Peers {
		peer.Trick = true
		peer.KeepAlive = 5

		addr, err := iputils.ParseResolveAddressPort(peer.Endpoint, false, opts.DnsAddr.String())
		if err == nil {
			peer.Endpoint = addr.String()
		}

		conf.Peers[i] = peer
	}

	var werr error
	var tnet *netstack.Net
	var tunDev tun.Device
	var dev *device.Device
	for _, t := range []string{"t1", "t2", "t0"} {
		tunDev, tnet, werr = netstack.CreateNetTUN(conf.Interface.Addresses, conf.Interface.DNS, conf.Interface.MTU)
		if werr != nil {
			continue
		}

		dev, werr = establishWireguard(ctx, l, conf, tunDev, opts.FwMark, t)
		if werr != nil {
			_ = tunDev.Close()
			continue
		}

		werr = usermodeTunTest(ctx, l, tnet, opts.TestURL)
		if werr != nil {
			dev.BindClose()
			dev.Close()
			continue
		}
		break
	}
	if werr != nil {
		return werr
	}
	attachDeviceCleanup(ctx, dev)

	_, err = wiresocks.StartProxy(ctx, l, tnet, opts.Bind)
	if err != nil {
		return err
	}

	if opts.OnConnected != nil {
		ep := ""
		if len(conf.Peers) > 0 {
			ep = conf.Peers[0].Endpoint
		}
		opts.OnConnected(ConnectedInfo{
			Mode:     "Custom WireGuard",
			Endpoint: ep,
			Bind:     opts.Bind,
			HasHTTP:  true,
		})
	} else {
		l.Info("serving proxy", "address", opts.Bind)
	}

	return nil
}

func runWarp(ctx context.Context, l *slog.Logger, opts WarpOptions, endpoints []string, onStall func()) error {
	ident, err := loadOrCreateIdentity(ctx, l, opts, "primary")
	if err != nil {
		l.Error("couldn't load primary warp identity")
		return err
	}

	tnet, dev, activeEP, err := connectFirstWorkingEndpoint(ctx, l, ident, opts, endpoints)
	if err != nil {
		return err
	}
	_ = dev

	_, err = wiresocks.StartProxy(ctx, l, tnet, opts.Bind)
	if err != nil {
		return err
	}

	if opts.Watchdog && onStall != nil {
		go watchTunnelHealth(ctx, l, tnet, opts.TestURL, onStall)
	}
	if opts.OnConnected != nil {
		opts.OnConnected(ConnectedInfo{
			Mode:     "WARP+",
			Endpoint: activeEP,
			Bind:     opts.Bind,
			HasHTTP:  true,
		})
	} else {
		l.Info("serving proxy", "address", opts.Bind)
	}
	return nil
}

func runWarpInWarp(ctx context.Context, l *slog.Logger, opts WarpOptions, endpoints []string) error {
	ident1, err := loadOrCreateIdentity(ctx, l, opts, "primary")
	if err != nil {
		l.Error("couldn't load primary warp identity")
		return err
	}

	tnet1, dev1, activeEP, err := connectFirstWorkingEndpoint(ctx, l.With("gool", "outer"), ident1, opts, endpoints)
	if err != nil {
		return err
	}
	attachDeviceCleanup(ctx, dev1)

	innerEP := activeEP
	if len(endpoints) > 1 && endpoints[1] != activeEP {
		innerEP = endpoints[1]
	}

	addr, err := wiresocks.NewVtunUDPForwarder(ctx, netip.MustParseAddrPort("127.0.0.1:0"), innerEP, tnet1, singleMTU)
	if err != nil {
		return err
	}

	ident2, err := loadOrCreateIdentity(ctx, l, opts, "secondary")
	if err != nil {
		l.Error("couldn't load secondary warp identity")
		return err
	}

	conf := generateWireguardConfig(ident2)
	conf.Interface.MTU = doubleMTU
	conf.Interface.DNS = []netip.Addr{opts.DnsAddr}

	for i, peer := range conf.Peers {
		peer.Endpoint = addr.String()
		peer.KeepAlive = 20

		if opts.Reserved != "" {
			r, err := wiresocks.ParseReserved(opts.Reserved)
			if err != nil {
				return err
			}
			peer.Reserved = r
		}

		conf.Peers[i] = peer
	}

	tunDev, tnet2, err := netstack.CreateNetTUN(conf.Interface.Addresses, conf.Interface.DNS, conf.Interface.MTU)
	if err != nil {
		return err
	}

	dev2, err := establishWireguard(ctx, l.With("gool", "inner"), &conf, tunDev, opts.FwMark, "t0")
	if err != nil {
		_ = tunDev.Close()
		return err
	}

	if err := usermodeTunTest(ctx, l, tnet2, opts.TestURL); err != nil {
		dev2.BindClose()
		dev2.Close()
		return err
	}

	_, err = wiresocks.StartProxy(ctx, l, tnet2, opts.Bind)
	if err != nil {
		return err
	}

	if opts.OnConnected != nil {
		opts.OnConnected(ConnectedInfo{
			Mode:     "WARP-in-WARP (Gool)",
			Endpoint: activeEP,
			Bind:     opts.Bind,
			HasHTTP:  true,
		})
	} else {
		l.Info("serving proxy", "address", opts.Bind)
	}
	return nil
}

func runWarpWithPsiphon(ctx context.Context, l *slog.Logger, opts WarpOptions, endpoints []string, onStall func()) error {
	ident, err := loadOrCreateIdentity(ctx, l, opts, "primary")
	if err != nil {
		l.Error("couldn't load primary warp identity")
		return err
	}

	tnet, dev, activeEP, err := connectFirstWorkingEndpoint(ctx, l, ident, opts, endpoints)
	if err != nil {
		return err
	}
	attachDeviceCleanup(ctx, dev)

	warpBind, err := wiresocks.StartProxy(ctx, l, tnet, netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		return err
	}

	err = psiphon.RunPsiphon(ctx, l.With("subsystem", "psiphon"), warpBind, opts.CacheDir, opts.Bind, opts.Psiphon.Country, opts.PsiphonTimeout, opts.Proxy)
	if err != nil {
		return fmt.Errorf("unable to run psiphon: %w", err)
	}

	if opts.Watchdog && onStall != nil {
		go watchTunnelHealth(ctx, l, tnet, opts.TestURL, onStall)
	}
	if opts.OnConnected != nil {
		opts.OnConnected(ConnectedInfo{
			Mode:     "WARP+ -> Psiphon",
			Endpoint: activeEP,
			Bind:     opts.Bind,
			Country:  opts.Psiphon.Country,
			HasHTTP:  false,
		})
	} else {
		l.Info("serving proxy", "address", opts.Bind)
	}
	return nil
}

func generateWireguardConfig(i *warp.Identity) wiresocks.Configuration {
	priv, _ := wiresocks.EncodeBase64ToHex(i.PrivateKey)
	pub, _ := wiresocks.EncodeBase64ToHex(i.Config.Peers[0].PublicKey)
	clientID, _ := base64.StdEncoding.DecodeString(i.Config.ClientID)
	return wiresocks.Configuration{
		Interface: &wiresocks.InterfaceConfig{
			PrivateKey: priv,
			Addresses: []netip.Addr{
				netip.MustParseAddr(i.Config.Interface.Addresses.V4),
				netip.MustParseAddr(i.Config.Interface.Addresses.V6),
			},
		},
		Peers: []wiresocks.PeerConfig{{
			PublicKey:    pub,
			PreSharedKey: "0000000000000000000000000000000000000000000000000000000000000000",
			AllowedIPs: []netip.Prefix{
				netip.MustParsePrefix("0.0.0.0/0"),
				netip.MustParsePrefix("::/0"),
			},
			Endpoint: i.Config.Peers[0].Endpoint.Host,
			Reserved: [3]byte{clientID[0], clientID[1], clientID[2]},
		}},
	}
}

// bootstrapIdentityViaWarp opens a temporary ~2s WARP UDP tunnel using a dedicated
// bootstrap identity, registers the user's own unique wgcf-identity.json inside the
// encrypted WireGuard tunnel (100% invisible to ISP SNI DPI), saves it, and closes
// the bootstrap device immediately.
func bootstrapIdentityViaWarp(ctx context.Context, l *slog.Logger, opts WarpOptions, idPath string) (*warp.Identity, error) {
	bootIdent := warp.RandomBootstrapIdentity()
	bootCtx, bootCancel := context.WithTimeout(ctx, 45*time.Second)
	defer bootCancel()

	var bootEndpoints []string
	if opts.Endpoint != "" && opts.Scan == nil {
		bootEndpoints = []string{opts.Endpoint}
	} else {
		scanOpts := wiresocks.ScanOptions{
			V4:     true,
			MaxRTT: 1200 * time.Millisecond,
		}
		if opts.Scan != nil {
			scanOpts = *opts.Scan
		}
		scanOpts.PrivateKey = bootIdent.PrivateKey
		scanOpts.PublicKey = bootIdent.Config.Peers[0].PublicKey
		l.Info("scanning clean WARP UDP endpoints for registration bootstrap")
		res, err := wiresocks.RunScan(bootCtx, l, scanOpts)
		if err != nil || len(res) == 0 {
			return nil, fmt.Errorf("bootstrap UDP scan failed: %w", err)
		}
		for _, r := range res {
			bootEndpoints = append(bootEndpoints, r.AddrPort.String())
		}
	}

	tnet, dev, activeEP, err := connectFirstWorkingEndpoint(bootCtx, l, &bootIdent, opts, bootEndpoints)
	if err != nil {
		return nil, fmt.Errorf("bootstrap WARP UDP connect failed: %w", err)
	}
	defer dev.Close()
	l.Info("temporary WARP UDP bootstrap tunnel connected", "endpoint", activeEP)

	tunnelAPI := warp.NewWarpAPIWithDialer(l, func(dctx context.Context, addr netip.AddrPort) (net.Conn, error) {
		return tnet.DialContextTCPAddrPort(dctx, addr)
	})

	ident, err := warp.CreateAndSaveIdentityWithAPI(l, idPath, opts.License, tunnelAPI)
	if err != nil {
		return nil, fmt.Errorf("registration inside WARP bootstrap tunnel failed: %w", err)
	}
	return ident, nil
}

// loadOrCreateIdentity loads a cached WARP identity or registers a new one.
// If direct registration to api.cloudflareclient.com is blocked by ISP DPI, it
// automatically bootstraps registration inside a temporary WARP UDP tunnel (and
// falls back to direct Psiphon only if UDP is blocked).
func loadOrCreateIdentity(ctx context.Context, l *slog.Logger, opts WarpOptions, subDir string) (*warp.Identity, error) {
	idPath := path.Join(opts.CacheDir, subDir)
	if opts.Proxy != "" {
		if existing, loadErr := warp.LoadIdentity(idPath); loadErr == nil && (opts.License == "" || existing.Account.License == opts.License) {
			l.Info("successfully loaded cached warp identity")
			return &existing, nil
		}
		l.Info("registering WARP identity via custom proxy", "proxy", opts.Proxy)
		proxyAPI, pErr := warp.NewWarpAPIWithProxyURL(l, opts.Proxy)
		if pErr != nil {
			return nil, pErr
		}
		ident, regErr := warp.CreateAndSaveIdentityWithAPI(l, idPath, opts.License, proxyAPI)
		if regErr != nil {
			return nil, fmt.Errorf("WARP registration via proxy (%s) failed: %w", opts.Proxy, regErr)
		}
		return ident, nil
	}
	ident, err := warp.LoadOrCreateIdentity(l, idPath, opts.License)
	if err == nil {
		return ident, nil
	}
	if ctx.Err() != nil {
		return nil, err
	}

	l.Warn("direct WARP API blocked by ISP; bootstrapping registration via temporary WARP UDP tunnel", "err", err)
	if bootIdent, wErr := bootstrapIdentityViaWarp(ctx, l, opts, idPath); wErr == nil {
		return bootIdent, nil
	} else {
		l.Warn("WARP UDP bootstrap failed; falling back to direct Psiphon bootstrap", "err", wErr)
	}

	if ctx.Err() != nil {
		return nil, err
	}

	ln, lErr := net.Listen("tcp", "127.0.0.1:0")
	if lErr != nil {
		return nil, fmt.Errorf("direct registration failed (%w); bootstrap port alloc failed: %v", err, lErr)
	}
	socksAddr := netip.MustParseAddrPort(ln.Addr().String())
	_ = ln.Close()

	bootCtx, bootCancel := context.WithTimeout(ctx, 60*time.Second)
	defer bootCancel()

	bootDir := path.Join(opts.CacheDir, "psiphon-bootstrap")
	if bErr := psiphon.RunPsiphonBootstrap(bootCtx, l, bootDir, socksAddr, 35); bErr != nil {
		return nil, fmt.Errorf("direct registration failed (%w); Psiphon bootstrap failed: %v", err, bErr)
	}

	proxyAPI, pErr := warp.NewWarpAPIWithProxy(l, socksAddr)
	if pErr != nil {
		bootCancel()
		return nil, pErr
	}

	ident, regErr := warp.CreateAndSaveIdentityWithAPI(l, idPath, opts.License, proxyAPI)
	bootCancel()
	time.Sleep(350 * time.Millisecond)
	if regErr != nil {
		return nil, fmt.Errorf("WARP registration over Psiphon bootstrap failed: %w", regErr)
	}
	return ident, nil
}
