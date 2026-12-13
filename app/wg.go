package app

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/TernuxPJ/OryvexWPlus/wireguard/conn"
	"github.com/TernuxPJ/OryvexWPlus/wireguard/device"
	wgtun "github.com/TernuxPJ/OryvexWPlus/wireguard/tun"
	"github.com/TernuxPJ/OryvexWPlus/wireguard/tun/netstack"
	"github.com/TernuxPJ/OryvexWPlus/wiresocks"
)

func buildTestURLs(primary string) []string {
	defaults := []string{
		"http://cp.cloudflare.com/generate_204",
		"https://1.1.1.1/cdn-cgi/trace",
		"http://connectivity.cloudflareclient.com/cdn-cgi/trace",
	}
	seen := make(map[string]struct{}, len(defaults)+1)
	out := make([]string, 0, len(defaults)+1)
	if primary != "" {
		seen[primary] = struct{}{}
		out = append(out, primary)
	}
	for _, u := range defaults {
		if _, ok := seen[u]; !ok {
			seen[u] = struct{}{}
			out = append(out, u)
		}
	}
	return out
}

func usermodeTunTest(ctx context.Context, l *slog.Logger, tnet *netstack.Net, primaryURL string) error {
	testCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	urls := buildTestURLs(primaryURL)
	transport := &http.Transport{
		DialContext:           tnet.DialContext,
		ResponseHeaderTimeout: 5 * time.Second,
		DisableKeepAlives:     true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   6 * time.Second,
	}

	var lastErr error
	for attempt := 0; attempt < len(urls)*2; attempt++ {
		select {
		case <-testCtx.Done():
			if lastErr != nil {
				return fmt.Errorf("connection test timed out (%v)", lastErr)
			}
			return testCtx.Err()
		default:
		}

		targetURL := urls[attempt%len(urls)]
		req, err := http.NewRequestWithContext(testCtx, http.MethodGet, targetURL, nil)
		if err != nil {
			lastErr = err
			continue
		}

		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			l.Debug("connection probe failed", "url", targetURL, "err", err)
			select {
			case <-testCtx.Done():
				return fmt.Errorf("connection test timed out (%v)", lastErr)
			case <-time.After(400 * time.Millisecond):
			}
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			l.Info("connection test successful", "status", resp.StatusCode)
			return nil
		}

		lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
		l.Debug("connection probe unexpected status", "url", targetURL, "status", resp.StatusCode)
		select {
		case <-testCtx.Done():
			return fmt.Errorf("connection test timed out (%v)", lastErr)
		case <-time.After(400 * time.Millisecond):
		}
	}

	if lastErr != nil {
		return fmt.Errorf("connection test failed: %w", lastErr)
	}
	return fmt.Errorf("connection test failed")
}

func waitHandshake(ctx context.Context, l *slog.Logger, dev *device.Device) error {
	lastHandshakeSecs := "0"
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		get, err := dev.IpcGet()
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(strings.NewReader(get))
		for scanner.Scan() {
			line := scanner.Text()
			if line == "" {
				break
			}

			key, value, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}

			if key == "last_handshake_time_sec" {
				lastHandshakeSecs = value
				break
			}
		}
		if lastHandshakeSecs != "0" {
			l.Debug("handshake complete")
			break
		}

		l.Debug("waiting on handshake")
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(750 * time.Millisecond):
		}
	}

	return nil
}

func establishWireguard(ctx context.Context, l *slog.Logger, conf *wiresocks.Configuration, tunDev wgtun.Device, fwmark uint32, t string) (*device.Device, error) {
	// create the IPC message to establish the wireguard conn
	var request bytes.Buffer

	request.WriteString(fmt.Sprintf("private_key=%s\n", conf.Interface.PrivateKey))
	if fwmark != 0 {
		request.WriteString(fmt.Sprintf("fwmark=%d\n", fwmark))
	}

	for _, peer := range conf.Peers {
		request.WriteString(fmt.Sprintf("public_key=%s\n", peer.PublicKey))
		request.WriteString(fmt.Sprintf("persistent_keepalive_interval=%d\n", peer.KeepAlive))
		request.WriteString(fmt.Sprintf("preshared_key=%s\n", peer.PreSharedKey))
		request.WriteString(fmt.Sprintf("endpoint=%s\n", peer.Endpoint))
		request.WriteString(fmt.Sprintf("trick=%s\n", t))
		request.WriteString(fmt.Sprintf("reserved=%d,%d,%d\n", peer.Reserved[0], peer.Reserved[1], peer.Reserved[2]))

		for _, cidr := range peer.AllowedIPs {
			request.WriteString(fmt.Sprintf("allowed_ip=%s\n", cidr))
		}
	}

	dev := device.NewDevice(
		tunDev,
		conn.NewDefaultBind(),
		device.NewSLogger(l.With("subsystem", "wireguard-go")),
	)

	if err := dev.IpcSet(request.String()); err != nil {
		dev.Close()
		return nil, err
	}

	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}

	hsCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	if err := waitHandshake(hsCtx, l, dev); err != nil {
		dev.BindClose()
		dev.Close()
		return nil, err
	}

	return dev, nil
}
