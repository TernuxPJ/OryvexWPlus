package warp

import (
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"time"

	"github.com/TernuxPJ/OryvexWPlus/iputils"
	"github.com/avast/retry-go"

	"github.com/noql-net/certpool"
	tls "github.com/refraction-networking/utls"
)

// Dialer is a struct that holds various options for custom dialing.
type Dialer struct {
	l *slog.Logger
}

const (
	utlsExtensionSNICurve uint16 = 0x15
	dialTimeout                  = 4 * time.Second
	handshakeTimeout             = 4 * time.Second
)

// Real Cloudflare prefixes that serve api.cloudflareclient.com over HTTPS.
var apiPrefixes = []netip.Prefix{
	netip.MustParsePrefix("162.159.137.0/24"),
	netip.MustParsePrefix("162.159.138.0/24"),
	netip.MustParsePrefix("141.101.113.0/24"),
}

func randomAPIIP() (netip.Addr, error) {
	prefix := apiPrefixes[rand.IntN(len(apiPrefixes))]
	return iputils.RandomIPFromPrefix(prefix)
}

// tlsRecordFragConn splits the very first TLS Handshake record (ClientHello)
// into multiple valid TLS Handshake records (TLS Record Layer Fragmentation)
// and sends each small record with TCP_NODELAY + short pacing to bypass SNI DPI.
type tlsRecordFragConn struct {
	net.Conn
	done bool
}

func (f *tlsRecordFragConn) Write(b []byte) (int, error) {
	if f.done || len(b) <= 5 {
		return f.Conn.Write(b)
	}
	f.done = true
	if tc, ok := f.Conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	// If this is a TLS Handshake record (0x16), split the handshake payload into
	// multiple valid TLS records (10..20 bytes each) to defeat stateful SNI DPI.
	if b[0] == 0x16 && len(b) > 5 {
		recLen := int(b[3])<<8 | int(b[4])
		if 5+recLen <= len(b) && recLen > 16 {
			payload := b[5 : 5+recLen]
			pos := 0
			for pos < len(payload) {
				chunkSize := 10 + rand.IntN(11) // 10..20 bytes
				end := pos + chunkSize
				if end > len(payload) {
					end = len(payload)
				}
				part := payload[pos:end]
				rec := make([]byte, 5+len(part))
				rec[0] = 0x16
				rec[1] = 0x03
				rec[2] = 0x01
				rec[3] = byte(len(part) >> 8)
				rec[4] = byte(len(part))
				copy(rec[5:], part)
				if _, err := f.Conn.Write(rec); err != nil {
					return 0, err
				}
				pos = end
				if pos < len(payload) {
					time.Sleep(8 * time.Millisecond)
				}
			}
			if 5+recLen < len(b) {
				if _, err := f.Conn.Write(b[5+recLen:]); err != nil {
					return 0, err
				}
			}
			return len(b), nil
		}
	}

	// Fallback: raw TCP chunking
	total := 0
	const chunk = 12
	for total < len(b) {
		end := total + chunk
		if end > len(b) {
			end = len(b)
		}
		n, err := f.Conn.Write(b[total:end])
		total += n
		if err != nil {
			return total, err
		}
		if end < len(b) {
			time.Sleep(8 * time.Millisecond)
		}
	}
	return total, nil
}

// SNICurveExtension implements SNICurve (0x15) extension
type SNICurveExtension struct {
	*tls.GenericExtension
	SNICurveLen int
	WillPad     bool
}

func (e *SNICurveExtension) Len() int {
	if e.WillPad {
		return 4 + e.SNICurveLen
	}
	return 0
}

func (e *SNICurveExtension) Read(b []byte) (n int, err error) {
	if !e.WillPad {
		return 0, io.EOF
	}
	if len(b) < e.Len() {
		return 0, io.ErrShortBuffer
	}
	b[0] = byte(utlsExtensionSNICurve >> 8)
	b[1] = byte(utlsExtensionSNICurve)
	b[2] = byte(e.SNICurveLen >> 8)
	b[3] = byte(e.SNICurveLen)
	y := make([]byte, 1200)
	copy(b[4:], y)
	return e.Len(), io.EOF
}

const SNICurveSize = 1200

func spec(sni string) *tls.ClientHelloSpec {
	return &tls.ClientHelloSpec{
		TLSVersMax: tls.VersionTLS12,
		TLSVersMin: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.GREASE_PLACEHOLDER,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_AES_128_GCM_SHA256,
			tls.FAKE_TLS_DHE_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_RSA_WITH_AES_256_CBC_SHA,
		},
		Extensions: []tls.TLSExtension{
			&SNICurveExtension{
				SNICurveLen: SNICurveSize,
				WillPad:     true,
			},
			&tls.SupportedCurvesExtension{Curves: []tls.CurveID{tls.X25519, tls.CurveP256}},
			&tls.SupportedPointsExtension{SupportedPoints: []byte{0}},
			&tls.SessionTicketExtension{},
			&tls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}},
			&tls.SignatureAlgorithmsExtension{
				SupportedSignatureAlgorithms: []tls.SignatureScheme{
					tls.ECDSAWithP256AndSHA256,
					tls.ECDSAWithP384AndSHA384,
					tls.ECDSAWithP521AndSHA512,
					tls.PSSWithSHA256,
					tls.PSSWithSHA384,
					tls.PSSWithSHA512,
					tls.PKCS1WithSHA256,
					tls.PKCS1WithSHA384,
					tls.PKCS1WithSHA512,
					tls.ECDSAWithSHA1,
					tls.PKCS1WithSHA1,
				},
			},
			&tls.KeyShareExtension{KeyShares: []tls.KeyShare{
				{Group: tls.CurveID(tls.GREASE_PLACEHOLDER), Data: []byte{0}},
				{Group: tls.X25519},
			}},
			&tls.PSKKeyExchangeModesExtension{Modes: []uint8{1}},
			&tls.SNIExtension{ServerName: sni},
		},
		GetSessionID: nil,
	}
}

func dialPlain(network, targetAddr string, fragment bool) (net.Conn, error) {
	plainDialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 5 * time.Second,
	}
	conn, err := plainDialer.Dial(network, targetAddr)
	if err != nil {
		return nil, err
	}
	if fragment {
		return &tlsRecordFragConn{Conn: conn}, nil
	}
	return conn, nil
}

func dialChrome(network, targetAddr, sni string, fragment bool) (net.Conn, error) {
	plainConn, err := dialPlain(network, targetAddr, fragment)
	if err != nil {
		return nil, err
	}
	tlsConfig := tls.Config{
		ServerName: sni,
		MinVersion: tls.VersionTLS12,
		RootCAs:    certpool.Roots(),
	}
	tlsConn := tls.UClient(plainConn, &tlsConfig, tls.HelloChrome_Auto)
	if err := plainConn.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		_ = plainConn.Close()
		return nil, err
	}
	if err := tlsConn.Handshake(); err != nil {
		_ = plainConn.Close()
		return nil, err
	}
	_ = plainConn.SetDeadline(time.Time{})
	return tlsConn, nil
}

func dialCurve(network, targetAddr, sni string, fragment bool) (net.Conn, error) {
	plainConn, err := dialPlain(network, targetAddr, fragment)
	if err != nil {
		return nil, err
	}
	config := tls.Config{
		ServerName: sni,
		MinVersion: tls.VersionTLS12,
		RootCAs:    certpool.Roots(),
	}
	utlsConn := tls.UClient(plainConn, &config, tls.HelloCustom)
	if err := utlsConn.ApplyPreset(spec(sni)); err != nil {
		_ = plainConn.Close()
		return nil, fmt.Errorf("uTlsConn.ApplyPreset() error: %w", err)
	}
	if err := plainConn.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		_ = plainConn.Close()
		return nil, err
	}
	if err := utlsConn.Handshake(); err != nil {
		_ = plainConn.Close()
		return nil, fmt.Errorf("uTlsConn.Handshake() error: %w", err)
	}
	_ = plainConn.SetDeadline(time.Time{})
	return utlsConn, nil
}

// TLSDial dials a TLS connection with TLS record-layer fragmentation and fast fallback.
func (d *Dialer) TLSDial(network, addr string) (net.Conn, error) {
	sni, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}

	var tlsConn net.Conn

	dialWithRotation := func(label string, attempts uint, fn func(string, string, string) (net.Conn, error)) error {
		d.l.Info("attempting TLS dial", "profile", label)
		return retry.Do(
			func() error {
				ip, ipErr := randomAPIIP()
				if ipErr != nil {
					return ipErr
				}
				target := netip.AddrPortFrom(ip, 443).String()
				conn, dialErr := fn(network, target, sni)
				if dialErr != nil {
					return fmt.Errorf("%s: %w", target, dialErr)
				}
				tlsConn = conn
				return nil
			},
			retry.Attempts(attempts),
			retry.Delay(150*time.Millisecond),
			retry.DelayType(retry.FixedDelay),
			retry.OnRetry(func(n uint, rErr error) {
				d.l.Info("retrying TLS dial", "profile", label, "attempt", n+1, "error", rErr)
			}),
		)
	}

	err = dialWithRotation("tlsfrag-chrome", 2, func(n, t, s string) (net.Conn, error) { return dialChrome(n, t, s, true) })
	if err != nil {
		err = dialWithRotation("tlsfrag-sni-curve", 1, func(n, t, s string) (net.Conn, error) { return dialCurve(n, t, s, true) })
	}
	if err != nil {
		d.l.Info("attempting direct TLS record-frag dial", "addr", addr)
		tlsConn, err = dialChrome(network, addr, sni, true)
	}
	if err != nil {
		return nil, fmt.Errorf("TLS dial failed: %w", err)
	}

	return tlsConn, nil
}
