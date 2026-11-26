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

// SafeDialer resolves DNS once per connection, rejects private/loopback/link-local/
// cloud-metadata CIDRs, and dials the validated IP literal directly to prevent
// TOCTOU DNS rebinding and SSRF attacks.
type SafeDialer struct {
	AllowLoopback bool
	Timeout       time.Duration
	LookupIP      func(ctx context.Context, host string) ([]netip.Addr, error)
}

func NewSafeDialer(allowLoopback bool) *SafeDialer {
	return &SafeDialer{
		AllowLoopback: allowLoopback,
		Timeout:       15 * time.Second,
		LookupIP: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
	}
}

// ValidateHost resolves host and returns the first safe pinned IP address.
func (d *SafeDialer) ValidateHost(ctx context.Context, host string) (netip.Addr, error) {
	clean := strings.TrimSpace(strings.Trim(host, "[]"))
	if clean == "" {
		return netip.Addr{}, fmt.Errorf("empty destination host")
	}

	if ip, err := netip.ParseAddr(clean); err == nil {
		if err := d.CheckIP(ip); err != nil {
			return netip.Addr{}, err
		}
		return ip, nil
	}

	if strings.EqualFold(clean, "metadata.google.internal") {
		return netip.Addr{}, fmt.Errorf("blocked metadata hostname %q", clean)
	}
	if strings.EqualFold(clean, "localhost") && !d.AllowLoopback {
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
	return addrs[0], nil
}

// CheckIP verifies a single resolved address against loopback, RFC1918, CGNAT,
// ULA, and link-local/cloud-metadata CIDRs.
func (d *SafeDialer) CheckIP(ip netip.Addr) error {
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

// DialContext pins the resolved safe IP for the underlying TCP dial while leaving
// TLS ServerName (SNI) on http.Transport intact.
func (d *SafeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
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

// BuildTLSConfig builds an optional mTLS / custom-CA tls.Config.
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
