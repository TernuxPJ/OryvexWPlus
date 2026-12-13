package psiphon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/protocol"
	"github.com/TernuxPJ/OryvexWPlus/warp"
)

// Countries lists supported Psiphon egress regions; DE (Germany) is the default first entry.
var Countries = []string{
	"DE",
	"AT",
	"AU",
	"BE",
	"BG",
	"CA",
	"CH",
	"CZ",
	"DK",
	"EE",
	"ES",
	"FI",
	"FR",
	"GB",
	"HR",
	"HU",
	"IE",
	"IN",
	"IT",
	"JP",
	"LV",
	"NL",
	"NO",
	"PL",
	"PT",
	"RO",
	"RS",
	"SE",
	"SG",
	"SK",
	"US",
}

// NoticeEvent represents the notices emitted by tunnel core.
type NoticeEvent struct {
	Data      map[string]interface{} `json:"data"`
	Type      string                 `json:"noticeType"`
	Timestamp string                 `json:"timestamp"`
}

var (
	psiphonMu       sync.Mutex
	activeCleanupCh chan struct{}
)

func waitPreviousShutdown(ctx context.Context) {
	psiphonMu.Lock()
	ch := activeCleanupCh
	psiphonMu.Unlock()
	if ch == nil {
		return
	}
	select {
	case <-ch:
	case <-time.After(4 * time.Second):
	case <-ctx.Done():
	}
}

func StartTunnel(ctx context.Context, l *slog.Logger, config *psiphon.Config, proxyURL string) error {
	waitPreviousShutdown(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	controllerCtx, cancel := context.WithCancel(ctx)
	if err := config.Commit(true); err != nil {
		cancel()
		return errors.New("config.Commit failed")
	}

	connected := make(chan struct{})
	errored := make(chan error, 1)
	controllerDone := make(chan struct{})
	cleanupDone := make(chan struct{})
	psiphonMu.Lock()
	activeCleanupCh = cleanupDone
	psiphonMu.Unlock()

	psiphon.SetNoticeWriter(psiphon.NewNoticeReceiver(
		func(notice []byte) {
			var event NoticeEvent
			if err := json.Unmarshal(notice, &event); err != nil {
				return
			}

			go func(event NoticeEvent) {
				l.Debug("psiphon core notice", "type", event.Type, "data", event.Data)
				switch event.Type {
				case "EstablishTunnelTimeout":
					select {
					case errored <- errors.New("psiphon tunnel establishment timeout"):
					default:
					}
				case "Tunnels":
					if count, ok := event.Data["count"].(float64); ok && count > 0 {
						select {
						case connected <- struct{}{}:
						default:
						}
					}
				}
			}(event)
		}))

	if err := psiphon.OpenDataStore(config); err != nil {
		cancel()
		close(cleanupDone)
		return fmt.Errorf("failed to open psiphon data store: %w", err)
	}

	if err := psiphon.ImportEmbeddedServerEntries(controllerCtx, config, "", ""); err != nil {
		cancel()
		psiphon.CloseDataStore()
		close(cleanupDone)
		return err
	}

	if proxyURL != "" {
		if err := prefetchServerListViaProxy(controllerCtx, l, config, proxyURL); err != nil {
			l.Warn("could not pre-fetch Psiphon server list via proxy; continuing with datastore", "err", err)
		}
	}

	controller, err := psiphon.NewController(config)
	if err != nil {
		cancel()
		psiphon.CloseDataStore()
		close(cleanupDone)
		return errors.New("psiphon.NewController failed")
	}

	go func() {
		defer close(controllerDone)
		controller.Run(controllerCtx)
		select {
		case errored <- errors.New("psiphon controller exited unexpectedly"):
		default:
		}
	}()

	cleanup := func() {
		cancel()
		select {
		case <-controllerDone:
		case <-time.After(4 * time.Second):
		}
		psiphon.CloseDataStore()
		psiphon.SetNoticeWriter(io.Discard)
		close(cleanupDone)
	}

	select {
	case <-connected:
		go func() {
			<-ctx.Done()
			cleanup()
		}()
		return nil
	case err := <-errored:
		cleanup()
		return err
	case <-ctx.Done():
		cleanup()
		return ctx.Err()
	}
}

func RunPsiphon(ctx context.Context, l *slog.Logger, wgBind netip.AddrPort, dir string, localSocksAddr netip.AddrPort, country string, timeoutSec int, proxyURL string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("unable to create psiphon cache dir: %w", err)
	}

	host := ""
	if !netip.MustParsePrefix("127.0.0.0/8").Contains(localSocksAddr.Addr()) {
		host = "any"
	}

	timeout := timeoutSec
	if timeout <= 0 {
		timeout = 90
	}
	config := psiphon.Config{
		EgressRegion:                                 country,
		ListenInterface:                              host,
		LocalSocksProxyPort:                          int(localSocksAddr.Port()),
		UpstreamProxyURL:                             fmt.Sprintf("socks5://%s", wgBind),
		DisableLocalHTTPProxy:                        true,
		PropagationChannelId:                         "FFFFFFFFFFFFFFFF",
		RemoteServerListDownloadFilename:             "remote_server_list",
		RemoteServerListSignaturePublicKey:           "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=",
		RemoteServerListUrl:                          "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed",
		SponsorId:                                    "FFFFFFFFFFFFFFFF",
		NetworkID:                                    "oryvexwplus",
		ClientPlatform:                               "Android_4.0.4_com.oryvex.wplus",
		AllowDefaultDNSResolverWithBindToDevice:      true,
		EstablishTunnelTimeoutSeconds:                &timeout,
		DataRootDirectory:                            dir,
		MigrateDataStoreDirectory:                    dir,
		MigrateObfuscatedServerListDownloadDirectory: dir,
		MigrateRemoteServerListDownloadFilename:      filepath.Join(dir, "server_list_compressed"),
	}

	l.Info("establishing Psiphon tunnel", "region", country)
	if err := StartTunnel(ctx, l, &config, proxyURL); err != nil {
		return fmt.Errorf("unable to start psiphon: %w", err)
	}
	l.Info("Psiphon tunnel connected", "region", country)
	return nil
}

// RunPsiphonBootstrap starts a direct temporary Psiphon tunnel (no upstream proxy, fastest region)
// solely to bootstrap WARP identity registration on ISPs that block api.cloudflareclient.com.
func RunPsiphonBootstrap(ctx context.Context, l *slog.Logger, dir string, localSocksAddr netip.AddrPort, timeoutSec int) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("unable to create psiphon bootstrap dir: %w", err)
	}
	timeout := timeoutSec
	if timeout <= 0 {
		timeout = 45
	}
	config := psiphon.Config{
		EgressRegion:                                 "",
		ListenInterface:                              "",
		LocalSocksProxyPort:                          int(localSocksAddr.Port()),
		DisableLocalHTTPProxy:                        true,
		PropagationChannelId:                         "FFFFFFFFFFFFFFFF",
		RemoteServerListDownloadFilename:             "remote_server_list",
		RemoteServerListSignaturePublicKey:           "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=",
		RemoteServerListUrl:                          "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed",
		SponsorId:                                    "FFFFFFFFFFFFFFFF",
		NetworkID:                                    "oryvexwplus-boot",
		ClientPlatform:                               "Android_4.0.4_com.oryvex.wplus",
		AllowDefaultDNSResolverWithBindToDevice:      true,
		EstablishTunnelTimeoutSeconds:                &timeout,
		DataRootDirectory:                            dir,
		MigrateDataStoreDirectory:                    dir,
		MigrateObfuscatedServerListDownloadDirectory: dir,
		MigrateRemoteServerListDownloadFilename:      filepath.Join(dir, "server_list_compressed"),
	}
	l.Info("establishing temporary Psiphon bootstrap tunnel for WARP registration")
	if err := StartTunnel(ctx, l, &config, ""); err != nil {
		return fmt.Errorf("psiphon bootstrap failed: %w", err)
	}
	l.Info("Psiphon bootstrap tunnel connected")
	return nil
}

func prefetchServerListViaProxy(ctx context.Context, l *slog.Logger, config *psiphon.Config, proxyURL string) error {
	l.Info("fetching Psiphon server list via custom proxy", "proxy", proxyURL)
	client, err := warp.NewHTTPClientWithProxyURL(proxyURL)
	if err != nil {
		return err
	}
	fetchURL := "https://s3.amazonaws.com/psiphon/web/mjr4-p23r-puwl/server_list_compressed"
	resp, err := client.Get(fetchURL)
	if err != nil {
		return fmt.Errorf("fetch s3 server list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("fetch s3 server list status: %s", resp.Status)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read s3 server list: %w", err)
	}
	reader, err := common.NewAuthenticatedDataPackageReader(bytes.NewReader(body), config.RemoteServerListSignaturePublicKey)
	if err != nil {
		return fmt.Errorf("verify s3 server list: %w", err)
	}
	if err := psiphon.StreamingStoreServerEntries(
		ctx,
		config,
		protocol.NewStreamingServerEntryDecoder(
			reader,
			common.GetCurrentTimestamp(),
			protocol.SERVER_ENTRY_SOURCE_REMOTE,
		),
		true,
	); err != nil {
		return fmt.Errorf("store s3 server entries: %w", err)
	}
	l.Info("imported Psiphon server list via proxy", "bytes", len(body))
	return nil
}
