package warp

import (
	"context"
	"crypto/tls"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"time"
)

type bootstrapSeed struct {
	priv     string
	pub      string
	clientID string
	v4       string
	v6       string
}

// Dedicated bootstrap-only WARP identities used strictly for ~2 seconds on a brand-new
// machine when the ISP blocks direct HTTPS access to api.cloudflareclient.com.
// Once the temporary WARP UDP tunnel registers the user's own unique wgcf-identity.json,
// the bootstrap tunnel is immediately torn down and never used again.
var bootstrapSeeds = []bootstrapSeed{
	{
		priv:     "WG3uJsraJa9sA/EBJ3XMS96Isycs8guha7ldts45ckA=",
		pub:      "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
		clientID: "MR2f",
		v4:       "172.16.0.2",
		v6:       "2606:4700:110:88f3:b6b9:844c:719e:1a85",
	},
	{
		priv:     "gJet0094xAMfn6TUvGGgFb704wougMpRyHnLcSSwyUA=",
		pub:      "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
		clientID: "w/gi",
		v4:       "172.16.0.2",
		v6:       "2606:4700:110:8c61:480a:20f3:b151:afe4",
	},
	{
		priv:     "2DD5UVrep1b0gU/MEyazcsw50aBZ34g1LcH9QOZND0k=",
		pub:      "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
		clientID: "HI7N",
		v4:       "172.16.0.2",
		v6:       "2606:4700:110:8a7b:dd11:deda:da24:bd2b",
	},
}

// RandomBootstrapIdentity returns a temporary WARP identity for one-time registration bootstrap.
func RandomBootstrapIdentity() Identity {
	s := bootstrapSeeds[rand.IntN(len(bootstrapSeeds))]
	return Identity{
		PrivateKey: s.priv,
		Config: IdentityConfig{
			ClientID: s.clientID,
			Interface: IdentityConfigInterface{
				Addresses: IdentityConfigInterfaceAddresses{
					V4: s.v4,
					V6: s.v6,
				},
			},
			Peers: []IdentityConfigPeer{
				{
					PublicKey: s.pub,
					Endpoint: IdentityConfigPeerEndpoint{
						Host: "engage.cloudflareclient.com:2408",
					},
				},
			},
		},
	}
}

var bootstrapAPIEndpoints = []netip.AddrPort{
	netip.MustParseAddrPort("162.159.137.105:443"),
	netip.MustParseAddrPort("162.159.138.105:443"),
}

// NewWarpAPIWithDialer creates a WarpAPI client that dials Cloudflare's WARP API IPs
// directly through a caller-provided TCP dialer (e.g., an active WireGuard netstack tunnel),
// bypassing both ISP DPI and external DNS lookups.
func NewWarpAPIWithDialer(l *slog.Logger, dialTCP func(ctx context.Context, addr netip.AddrPort) (net.Conn, error)) *WarpAPI {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var lastErr error
			for _, ep := range bootstrapAPIEndpoints {
				conn, err := dialTCP(ctx, ep)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
		TLSClientConfig: &tls.Config{
			ServerName: "api.cloudflareclient.com",
			MinVersion: tls.VersionTLS12,
		},
		ResponseHeaderTimeout: 12 * time.Second,
	}
	return &WarpAPI{
		l: l,
		client: &http.Client{
			Transport: transport,
			Timeout:   25 * time.Second,
		},
	}
}
