package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
)

var (
	cgnatPrefix    = netip.MustParsePrefix("100.64.0.0/10")
	metadataPrefix = netip.MustParsePrefix("169.254.0.0/16")
)

// SafeDialer resolves DNS once per connection, rejects private, loopback,
// link-local, CGNAT, and cloud-metadata CIDRs, and dials the validated IP
// literal directly to prevent TOCTOU DNS rebinding and SSRF attacks.
//
// In the proxy, [StreamableHTTPTransport], `internal/broker` (OAuth token
// calls), and `internal/sandbox` (egress proxy) use SafeDialer for outbound
// TCP connections.
//
// SafeDialer is safe for concurrent use once configured; zero `Timeout`
// defaults to 15s and nil `LookupIP` defaults to `net.DefaultResolver`.
type SafeDialer struct {
	AllowLoopback bool
	Timeout       time.Duration
	LookupIP      func(ctx context.Context, host string) ([]netip.Addr, error)
}

// NewSafeDialer constructs a [SafeDialer] with a 15s dial timeout and the
// standard system DNS resolver.
//
// In the proxy, [StreamableHTTPTransport.Start], `internal/broker`, and
// `internal/sandbox` call NewSafeDialer with `uCfg.AllowLoopback`.
//
// Set `allowLoopback` to `true` only for trusted local development or tests;
// private, CGNAT, and cloud-metadata IPs remain blocked regardless.
func NewSafeDialer(allowLoopback bool) *SafeDialer {
	return &SafeDialer{
		AllowLoopback: allowLoopback,
		Timeout:       15 * time.Second,
		LookupIP: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
	}
}

// ValidateHost resolves host and returns the first validated, unmapped IP
// address if every returned address passes [SafeDialer.CheckIP].
//
// In the proxy, [SafeDialer.DialContext] calls ValidateHost before opening a
// TCP socket, and `internal/sandbox` uses it to validate CONNECT targets.
//
// Brackets and trailing dots are stripped; `metadata.google.internal` and
// `metadata.goog` are always blocked, and `localhost` / `*.localhost` are
// blocked unless `AllowLoopback` is true. Nil receivers return an error.
func (d *SafeDialer) ValidateHost(ctx context.Context, host string) (netip.Addr, error) {
	if d == nil {
		return netip.Addr{}, fmt.Errorf("nil SafeDialer")
	}
	clean := strings.TrimRight(strings.TrimSpace(strings.Trim(host, "[]")), ".")
	if clean == "" {
		return netip.Addr{}, fmt.Errorf("empty destination host")
	}

	if ip, err := netip.ParseAddr(clean); err == nil {
		if err := d.CheckIP(ip); err != nil {
			return netip.Addr{}, err
		}
		return ip.Unmap(), nil
	}

	low := strings.ToLower(clean)
	if low == "metadata.google.internal" || low == "metadata.goog" {
		return netip.Addr{}, fmt.Errorf("blocked metadata hostname %q", clean)
	}
	if (low == "localhost" || strings.HasSuffix(low, ".localhost")) && !d.AllowLoopback {
		return netip.Addr{}, fmt.Errorf("blocked loopback hostname %q", clean)
	}

	lookup := d.LookupIP
	if lookup == nil {
		lookup = func(ctx context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		}
	}
	addrs, err := lookup(ctx, clean)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("resolve %q: %w", clean, err)
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("no IP addresses resolved for %q", clean)
	}

	// Reject the entire lookup if ANY returned IP violates anti-SSRF rules.
	for _, ip := range addrs {
		if err := d.CheckIP(ip); err != nil {
			return netip.Addr{}, fmt.Errorf("host %q resolved to blocked address: %w", clean, err)
		}
	}
	return addrs[0].Unmap(), nil
}

// CheckIP verifies a single resolved address against loopback, RFC1918, ULA,
// CGNAT (`100.64.0.0/10`), multicast, unspecified, and link-local/metadata
// (`169.254.0.0/16`) CIDRs.
//
// In the proxy, [SafeDialer.ValidateHost] applies CheckIP to both IP literals
// and every DNS answer to block multi-A/AAAA SSRF pivots.
//
// IPv4-mapped IPv6 addresses are unmapped before inspection; nil receivers
// return an error.
func (d *SafeDialer) CheckIP(ip netip.Addr) error {
	if d == nil {
		return fmt.Errorf("nil SafeDialer")
	}
	ip = ip.Unmap()
	if !ip.IsValid() {
		return fmt.Errorf("invalid IP")
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalMulticast() || ip.IsLinkLocalUnicast() {
		return fmt.Errorf("blocked special/link-local IP %s", ip)
	}
	if metadataPrefix.Contains(ip) {
		return fmt.Errorf("blocked metadata IP %s", ip)
	}
	if ip.IsLoopback() {
		if !d.AllowLoopback {
			return fmt.Errorf("blocked loopback IP %s", ip)
		}
		return nil
	}
	if ip.IsPrivate() || cgnatPrefix.Contains(ip) {
		return fmt.Errorf("blocked private/CGNAT IP %s", ip)
	}
	return nil
}

// DialContext pins the validated safe IP for the underlying TCP dial while
// leaving TLS ServerName (SNI) on `http.Transport` intact.
//
// In the proxy, `http.Transport.DialContext` in [StreamableHTTPTransport] and
// `internal/broker` calls DialContext on every new connection.
//
// Nil receivers return an error; non-positive `Timeout` falls back to 15s.
func (d *SafeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d == nil {
		return nil, fmt.Errorf("nil SafeDialer")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid address %q: %w", addr, err)
	}
	ip, err := d.ValidateHost(ctx, host)
	if err != nil {
		return nil, err
	}

	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	rawDialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	return rawDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
}

// BuildTLSConfig builds a TLS 1.2+ `*tls.Config` with optional custom root CA
// and mutual-TLS client keypair from [config.TLSConfig].
//
// In the proxy, [StreamableHTTPTransport.Start] and `internal/broker` call
// BuildTLSConfig when configuring outbound HTTPS clients.
//
// File paths are expanded via [config.ExpandPath]. Specifying only one of
// `ClientCert` or `ClientKey` returns an error.
func BuildTLSConfig(cfg config.TLSConfig) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if cfg.CAFile != "" {
		caPEM, err := os.ReadFile(config.ExpandPath(cfg.CAFile))
		if err != nil {
			return nil, fmt.Errorf("read tls ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("parse tls ca_file: no certificates found")
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.ClientCert != "" || cfg.ClientKey != "" {
		if cfg.ClientCert == "" || cfg.ClientKey == "" {
			return nil, fmt.Errorf("both tls.client_cert and tls.client_key are required for mTLS")
		}
		cert, err := tls.LoadX509KeyPair(config.ExpandPath(cfg.ClientCert), config.ExpandPath(cfg.ClientKey))
		if err != nil {
			return nil, fmt.Errorf("load mTLS client certificate: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	return tlsCfg, nil
}
