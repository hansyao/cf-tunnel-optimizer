package main

import (
	"crypto/x509"
	"net/netip"
	"strings"
	"testing"
)

func TestProbeScope(t *testing.T) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(roots) || len(pool.Subjects()) != 2 {
		t.Fatal("expected two origin CA roots")
	}
	seen := map[netip.Addr]bool{}
	lines := strings.Split(strings.TrimSpace(endpoints), "\n")
	if len(lines) != 2 {
		t.Fatal("expected two regions")
	}
	for i, region := range []string{"198.41.192.0/24", "198.41.200.0/24"} {
		prefix := netip.MustParsePrefix(region)
		addresses := strings.Fields(lines[i])
		if len(addresses) != 10 {
			t.Fatal("expected ten addresses per region")
		}
		for _, s := range addresses {
			ip := netip.MustParseAddr(s)
			if !prefix.Contains(ip) || seen[ip] {
				t.Fatal(s)
			}
			seen[ip] = true
		}
	}
}

func TestMinRoundsAndPercentiles(t *testing.T) {
	c := candidate{Attempts: 1, OK: 1, Total: []int64{125}}
	c.summarize()
	if c.Score != nil {
		t.Fatal("single attempt scored")
	}
	c = candidate{Attempts: 3, OK: 3, Total: []int64{125, 100, 120}}
	c.summarize()
	if *c.P50 != 120 || *c.P95 != 125 || *c.Jitter != 5 || *c.Score != 94 {
		t.Fatal(c)
	}
}
