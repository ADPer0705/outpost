package transport

import (
	"context"
	"crypto/tls"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
)

func TestSafeDialerBlocksDNSRebindingAndMetadata(t *testing.T) {
	sd := NewSafeDialer(false)
	var lookupCount atomic.Int32
	sd.LookupIP = func(_ context.Context, host string) ([]netip.Addr, error) {
		n := lookupCount.Add(1)
		if n == 1 {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		// Second lookup rebinds to loopback!
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}

	// 1st lookup validates public IP.
	ip, err := sd.ValidateHost(context.Background(), "rebind.example.com")
	if err != nil || ip.String() != "93.184.216.34" {
		t.Fatalf("first ValidateHost failed: %v %v", ip, err)
	}

	// 2nd lookup rebinds to 127.0.0.1 -> blocked!
	if _, err := sd.ValidateHost(context.Background(), "rebind.example.com"); err == nil {
		t.Fatal("expected DNS rebinding to 127.0.0.1 to fail")
	}

	// Direct metadata & private CIDRs blocked even when AllowLoopback=true.
	sdLoop := NewSafeDialer(true)
	blockedLoop := []string{
		"169.254.169.254", "10.0.0.5", "172.16.1.1", "192.168.1.1", "100.64.0.1", "fc00::1",
	}
	for _, blocked := range blockedLoop {
		if err := sdLoop.CheckIP(netip.MustParseAddr(blocked)); err == nil {
			t.Fatalf("expected IP %s blocked even with AllowLoopback=true", blocked)
		}
	}
	if err := sdLoop.CheckIP(netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatalf("expected 127.0.0.1 allowed when AllowLoopback=true, got %v", err)
	}

	// Trailing-dot, *.localhost, metadata.goog, IPv4-mapped IPv6, and zoned
	// IPv4-mapped IPv6 addresses are blocked.
	for _, blockedHost := range []string{
		"localhost.",
		"sub.localhost",
		"metadata.google.internal.",
		"metadata.goog",
		"::ffff:169.254.169.254",
		"::ffff:169.254.169.254%eth0",
		"::ffff:127.0.0.1%eth0",
		"::ffff:10.0.0.1%eth0",
	} {
		if _, err := sd.ValidateHost(context.Background(), blockedHost); err == nil {
			t.Fatalf("expected host %q blocked", blockedHost)
		}
	}
	for _, zonedIP := range []string{
		"::ffff:169.254.169.254%eth0",
		"::ffff:127.0.0.1%eth0",
		"::ffff:10.0.0.1%eth0",
	} {
		if err := sd.CheckIP(netip.MustParseAddr(zonedIP)); err == nil {
			t.Fatalf("expected zoned IP %q blocked by CheckIP", zonedIP)
		}
	}

	unmapped, err := sd.ValidateHost(context.Background(), "::ffff:93.184.216.34")
	if err != nil || unmapped.String() != "93.184.216.34" {
		t.Fatalf("expected unmapped IPv4 93.184.216.34, got (%v, %v)", unmapped, err)
	}

	// Nil SafeDialer safety.
	var nilDialer *SafeDialer
	if _, err := nilDialer.ValidateHost(context.Background(), "example.com"); err == nil {
		t.Fatal("expected nil SafeDialer ValidateHost error")
	}
	if err := nilDialer.CheckIP(netip.MustParseAddr("93.184.216.34")); err == nil {
		t.Fatal("expected nil SafeDialer CheckIP error")
	}
	if _, err := nilDialer.DialContext(
		context.Background(), "tcp", "93.184.216.34:443",
	); err == nil {
		t.Fatal("expected nil SafeDialer DialContext error")
	}
}

func TestBuildTLSConfig(t *testing.T) {
	tlsCfg, err := BuildTLSConfig(config.TLSConfig{})
	if err != nil {
		t.Fatalf("default BuildTLSConfig: %v", err)
	}
	if tlsCfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected TLS 1.2 min version, got %v", tlsCfg.MinVersion)
	}

	badCA := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(badCA, []byte("not a cert"), 0o600); err != nil {
		t.Fatalf("write bad CA: %v", err)
	}
	if _, err := BuildTLSConfig(config.TLSConfig{CAFile: badCA}); err == nil {
		t.Fatal("expected invalid CA PEM error")
	}

	if _, err := BuildTLSConfig(config.TLSConfig{ClientCert: "/nonexistent/cert.pem"}); err == nil {
		t.Fatal("expected half-configured mTLS error")
	}
}
