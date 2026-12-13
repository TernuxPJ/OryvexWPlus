package wiresocks

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/TernuxPJ/OryvexWPlus/ipscanner"
	"github.com/TernuxPJ/OryvexWPlus/warp"
)

type ScanOptions struct {
	V4         bool
	V6         bool
	MaxRTT     time.Duration
	PrivateKey string
	PublicKey  string
}

func RunScan(ctx context.Context, l *slog.Logger, opts ScanOptions) (result []ipscanner.IPInfo, err error) {
	scanCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	scanner := ipscanner.NewScanner(
		ipscanner.WithLogger(l.With(slog.String("subsystem", "scanner"))),
		ipscanner.WithWarpPrivateKey(opts.PrivateKey),
		ipscanner.WithWarpPeerPublicKey(opts.PublicKey),
		ipscanner.WithUseIPv4(opts.V4),
		ipscanner.WithUseIPv6(opts.V6),
		ipscanner.WithMaxDesirableRTT(opts.MaxRTT),
		ipscanner.WithCidrList(warp.WarpPrefixes()),
	)

	scanner.Run(scanCtx)

	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	started := time.Now()

	for {
		ipList := scanner.GetAvailableIPs()
		elapsed := time.Since(started)

		// Collect up to 6 clean endpoints for automatic failover,
		// or proceed faster if 2+ found after 10s, or 1+ found after 25s.
		if len(ipList) >= 6 || (len(ipList) >= 2 && elapsed >= 10*time.Second) || (len(ipList) >= 1 && elapsed >= 25*time.Second) {
			limit := len(ipList)
			if limit > 6 {
				limit = 6
			}
			result = append(result, ipList[:limit]...)
			return result, nil
		}

		select {
		case <-scanCtx.Done():
			ipList = scanner.GetAvailableIPs()
			if len(ipList) > 0 {
				limit := len(ipList)
				if limit > 6 {
					limit = 6
				}
				return ipList[:limit], nil
			}
			if ctx.Err() != nil {
				return nil, errors.New("scan canceled by user")
			}
			return nil, errors.New("no clean WARP endpoints found within timeout")
		case <-t.C:
			continue
		}
	}
}
