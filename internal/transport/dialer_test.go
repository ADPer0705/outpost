package transport

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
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

	// 1st lookup validates public IP
	ip, err := sd.ValidateHost(context.Background(), "rebind.example.com")
	if err != nil || ip.String() != "93.184.216.34" {
		t.Fatalf("first ValidateHost failed: %v %v", ip, err)
	}

	// 2nd lookup rebinds to 127.0.0.1 -> blocked!
	if _, err := sd.ValidateHost(context.Background(), "rebind.example.com"); err == nil {
		t.Fatal("expected DNS rebinding to 127.0.0.1 to fail")
	}

	// Direct metadata & private CIDRs blocked even when AllowLoopback=true
	sdLoop := NewSafeDialer(true)
	for _, blocked := range []string{"169.254.169.254", "10.0.0.5", "172.16.1.1", "192.168.1.1", "100.64.0.1", "fc00::1"} {
		if err := sdLoop.CheckIP(netip.MustParseAddr(blocked)); err == nil {
			t.Fatalf("expected IP %s blocked even with AllowLoopback=true", blocked)
		}
	}
	if err := sdLoop.CheckIP(netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatalf("expected 127.0.0.1 allowed when AllowLoopback=true, got %v", err)
	}
}
