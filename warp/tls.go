package warp

import (
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"time"

	"github.com/avast/retry-go"
	"github.com/TernuxPJ/OryvexWPlus/iputils"

	"github.com/noql-net/certpool"
	tls "github.com/refraction-networking/utls"
)

// Dialer is a struct that holds various options for custom dialing.
type Dialer struct {
	l *slog.Logger
}

const (
	utlsExtensionSNICurve uint16 = 0x15
	dialTimeout                  = 5 * time.Second
	handshakeTimeout             = 6 * time.Second
)

var apiPrefixes = []netip.Prefix{
	netip.MustParsePrefix("162.159.192.0/24"),
	netip.MustParsePrefix("162.159.193.0/24"),
	netip.MustParsePrefix("162.159.195.0/24"),
	netip.MustParsePrefix("188.114.96.0/24"),
	netip.MustParsePrefix("188.114.97.0/24"),
	netip.MustParsePrefix("141.101.113.0/24"),
	netip.MustParsePrefix("104.16.0.0/16"),
}

func randomAPIIP() (netip.Addr, error) {
	prefix := apiPrefixes[rand.IntN(len(apiPrefixes))]
	return iputils.RandomIPFromPrefix(prefix)
}

// SNICurveExtension implements SNICurve (0x15) extension
type SNICurveExtension struct {
	*tls.GenericExtension
	SNICurveLen int
	WillPad     bool // set false to disable extension
}

// Len returns the length of the SNICurveExtension.
func (e *SNICurveExtension) Len() int {
	if e.WillPad {
		return 4 + e.SNICurveLen
	}
	return 0
}

// Read reads the SNICurveExtension.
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
			tls.TLS_AES_128_GCM_SHA256, // tls 1.3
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
			&tls.SupportedPointsExtension{SupportedPoints: []byte{0}}, // uncompressed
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
			&tls.PSKKeyExchangeModesExtension{Modes: []uint8{1}}, // pskModeDHE
			&tls.SNIExtension{ServerName: sni},
		},
		GetSessionID: nil,
	}
}

func makeTLSHelloPacketWithSNICurve(plainConn net.Conn, config *tls.Config, sni string) (*tls.UConn, error) {
	utlsConn := tls.UClient(plainConn, config, tls.HelloCustom)
	if err := utlsConn.ApplyPreset(spec(sni)); err != nil {
		return nil, fmt.Errorf("uTlsConn.ApplyPreset() error: %w", err)
	}
	if err := plainConn.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return nil, err
	}
	if err := utlsConn.Handshake(); err != nil {
		return nil, fmt.Errorf("uTlsConn.Handshake() error: %w", err)
	}
	_ = plainConn.SetDeadline(time.Time{})
	return utlsConn, nil
}

func dialCurve(network string, targetAddr, sni string) (net.Conn, error) {
	plainDialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 5 * time.Second,
	}
	plainConn, err := plainDialer.Dial(network, targetAddr)
	if err != nil {
		return nil, err
	}
	config := tls.Config{
		ServerName: sni,
		MinVersion: tls.VersionTLS12,
		RootCAs:    certpool.Roots(),
	}
	tlsConn, handshakeErr := makeTLSHelloPacketWithSNICurve(plainConn, &config, sni)
	if handshakeErr != nil {
		_ = plainConn.Close()
		return nil, handshakeErr
	}
	return tlsConn, nil
}

func dial2(network string, targetAddr, sni string) (net.Conn, error) {
	plainDialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 5 * time.Second,
	}
	plainConn, err := plainDialer.Dial(network, targetAddr)
	if err != nil {
		return nil, err
	}
	tlsConfig := tls.Config{
		ServerName: sni,
		MinVersion: tls.VersionTLS13,
		RootCAs:    certpool.Roots(),
	}
	tlsConn := tls.Client(plainConn, &tlsConfig)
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

func dial3(network string, targetAddr, sni string) (net.Conn, error) {
	plainDialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 5 * time.Second,
	}
	plainConn, err := plainDialer.Dial(network, targetAddr)
	if err != nil {
		return nil, err
	}
	tlsConfig := tls.Config{
		ServerName: sni,
		MinVersion: tls.VersionTLS13,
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

// TLSDial dials a TLS connection with strict handshake deadlines and multi-prefix IP rotation.
func (d *Dialer) TLSDial(network, addr string) (net.Conn, error) {
	sni, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}

	var tlsConn net.Conn

	dialWithRotation := func(label string, fn func(string, string, string) (net.Conn, error)) error {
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
			retry.Attempts(3),
			retry.Delay(300*time.Millisecond),
			retry.DelayType(retry.FixedDelay),
			retry.OnRetry(func(n uint, rErr error) {
				d.l.Info("retrying TLS dial", "profile", label, "attempt", n+1, "error", rErr)
			}),
		)
	}

	err = dialWithRotation("sni-curve", dialCurve)
	if err != nil {
		err = dialWithRotation("chrome-utls", dial3)
	}
	if err != nil {
		err = dialWithRotation("tls13-std", dial2)
	}
	if err != nil {
		d.l.Info("attempting direct TLS dial fallback", "addr", addr)
		tlsConn, err = dial3(network, addr, sni)
	}
	if err != nil {
		return nil, fmt.Errorf("TLS dial failed: %w", err)
	}

	return tlsConn, nil
}
