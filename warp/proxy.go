package warp

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// dialSOCKS4 performs a SOCKS4 / SOCKS4a TCP connect handshake.
func dialSOCKS4(ctx context.Context, proxyAddr, userID, targetAddr string, socks4a bool) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("invalid target port: %s", portStr)
	}

	var ip4 net.IP
	useDomain := false
	if parsed := net.ParseIP(host); parsed != nil {
		ip4 = parsed.To4()
		if ip4 == nil {
			return nil, fmt.Errorf("socks4 does not support IPv6 target: %s", host)
		}
	} else if socks4a {
		ip4 = net.IPv4(0, 0, 0, 1).To4()
		useDomain = true
	} else {
		ips, rErr := net.DefaultResolver.LookupIP(ctx, "ip4", host)
		if rErr != nil || len(ips) == 0 {
			// Fallback to SOCKS4a remote DNS if local DNS fails
			ip4 = net.IPv4(0, 0, 0, 1).To4()
			useDomain = true
		} else {
			ip4 = ips[0].To4()
		}
	}

	d := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	}

	req := make([]byte, 0, 16+len(userID)+len(host))
	req = append(req, 0x04, 0x01)
	var pbuf [2]byte
	binary.BigEndian.PutUint16(pbuf[:], uint16(portNum))
	req = append(req, pbuf[0], pbuf[1])
	req = append(req, ip4[0], ip4[1], ip4[2], ip4[3])
	req = append(req, []byte(userID)...)
	req = append(req, 0x00)
	if useDomain {
		req = append(req, []byte(host)...)
		req = append(req, 0x00)
	}

	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks4 write failed: %w", err)
	}

	var resp [8]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks4 read failed: %w", err)
	}
	if resp[1] != 0x5A {
		_ = conn.Close()
		return nil, fmt.Errorf("socks4 request rejected (code 0x%02x)", resp[1])
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// NewHTTPClientWithProxyURL creates a generic *http.Client routed through a user-supplied
// SOCKS5, SOCKS4/SOCKS4a, HTTP, or HTTPS proxy URL (bare host:port defaults to socks5://).
func NewHTTPClientWithProxyURL(rawProxy string) (*http.Client, error) {
	rawProxy = strings.TrimSpace(rawProxy)
	if rawProxy == "" {
		return nil, fmt.Errorf("empty proxy URL")
	}
	if !strings.Contains(rawProxy, "://") {
		rawProxy = "socks5://" + rawProxy
	}
	u, err := url.Parse(rawProxy)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL %q: %w", rawProxy, err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("invalid proxy URL %q: missing host:port", rawProxy)
	}

	scheme := strings.ToLower(u.Scheme)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		ResponseHeaderTimeout: 20 * time.Second,
	}

	switch scheme {
	case "http", "https":
		transport.Proxy = http.ProxyURL(u)
	case "socks5", "socks5h":
		var auth *proxy.Auth
		if u.User != nil {
			pw, _ := u.User.Password()
			auth = &proxy.Auth{User: u.User.Username(), Password: pw}
		}
		dialer, err := proxy.SOCKS5("tcp", u.Host, auth, &net.Dialer{Timeout: 10 * time.Second})
		if err != nil {
			return nil, fmt.Errorf("create socks5 dialer: %w", err)
		}
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if cd, ok := dialer.(proxy.ContextDialer); ok {
				return cd.DialContext(ctx, network, addr)
			}
			return dialer.Dial(network, addr)
		}
	case "socks4", "socks4a":
		userID := ""
		if u.User != nil {
			userID = u.User.Username()
		}
		use4a := scheme == "socks4a"
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialSOCKS4(ctx, u.Host, userID, addr, use4a)
		}
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q (supported: socks5, socks4, socks4a, http, https)", scheme)
	}

	return &http.Client{
		Transport: transport,
		Timeout:   45 * time.Second,
	}, nil
}

// NewWarpAPIWithProxyURL creates a WarpAPI client routed through a user-supplied
// SOCKS5, SOCKS4/SOCKS4a, HTTP, or HTTPS proxy URL (bare host:port defaults to socks5://).
func NewWarpAPIWithProxyURL(l *slog.Logger, rawProxy string) (*WarpAPI, error) {
	client, err := NewHTTPClientWithProxyURL(rawProxy)
	if err != nil {
		return nil, err
	}
	return &WarpAPI{
		l:      l,
		client: client,
	}, nil
}
