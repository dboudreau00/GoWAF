package proxy

import (
	"net/http"
	"net/netip"
	"net/url"
	"testing"

	"github.com/dboudreau00/GoWAF/internal/breaker"
	"github.com/dboudreau00/GoWAF/internal/config"
	"github.com/dboudreau00/GoWAF/internal/metrics"
)

func TestNormalizeHost(t *testing.T) {
	for in, want := range map[string]string{
		"app.example.com:8080": "app.example.com",
		"app.example.com":      "app.example.com",
		"APP.Example.COM:443":  "app.example.com",
		"app.example.com.":     "app.example.com",
		"[2001:db8::1]:8443":   "2001:db8::1",
		"":                     "",
	} {
		if got := normalizeHost(in); got != want {
			t.Errorf("normalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8::/32")}
	for _, tc := range []struct{ name, peer, xff, want string }{
		{"direct client", "203.0.113.5:1000", "1.1.1.1", "203.0.113.5"},
		{"one trusted hop", "10.0.0.1:1000", "203.0.113.5", "203.0.113.5"},
		{"two trusted hops", "10.0.0.1:1000", "203.0.113.5, 10.0.0.2", "203.0.113.5"},
		{"client made up the first entry", "10.0.0.1:1000", "1.1.1.1, 203.0.113.5", "203.0.113.5"},
		{"junk stops the walk", "10.0.0.1:1000", "203.0.113.5, junk, 10.0.0.2", "10.0.0.2"},
		{"entry with a port", "10.0.0.1:1000", "203.0.113.5:4711", "203.0.113.5"},
		{"no header", "10.0.0.1:1000", "", "10.0.0.1"},
		{"ipv6", "[2001:db8::1]:443", "2606:4700::1", "2606:4700::1"},
		{"mapped ipv4", "[::ffff:10.0.0.1]:443", "203.0.113.5", "203.0.113.5"},
	} {
		r := &http.Request{RemoteAddr: tc.peer, Header: http.Header{}}
		if tc.xff != "" {
			r.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got, _ := clientIP(r, trusted); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
}

func mustUpstream(t *testing.T, targets ...string) *upstream {
	t.Helper()
	up := &upstream{}
	for _, raw := range targets {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		up.targets = append(up.targets, &backendTarget{raw: raw, url: u})
	}
	return up
}

func disabledBreakers() *breaker.Group {
	return breaker.NewGroup(config.BreakerConfig{Enabled: false}, metrics.New())
}

func TestPickRoundRobins(t *testing.T) {
	up := mustUpstream(t, "http://a:1", "http://b:2", "http://c:3")
	g := disabledBreakers()

	seen := map[string]int{}
	for i := 0; i < 30; i++ {
		target, ok := up.pick(g)
		if !ok {
			t.Fatal("pick should succeed when backends are healthy")
		}
		seen[target.raw]++
	}
	if len(seen) != 3 {
		t.Fatalf("expected all 3 backends to be used, got %v", seen)
	}
	for backend, n := range seen {
		if n != 10 {
			t.Errorf("backend %s served %d of 30, want an even 10", backend, n)
		}
	}
}

func TestPickSkipsOpenBreakers(t *testing.T) {
	up := mustUpstream(t, "http://a:1", "http://b:2")
	g := breaker.NewGroup(config.BreakerConfig{
		Enabled: true, WindowSize: 10, WindowMs: 60000, ErrorThreshold: 0.5, CooldownMs: 60000, MinRequests: 5,
	}, metrics.New())

	// Drive the first backend's circuit open.
	for i := 0; i < 10; i++ {
		g.Record("http://a:1", false)
	}
	if g.State("http://a:1") != "open" {
		t.Fatal("precondition: backend a should be open")
	}

	for i := 0; i < 10; i++ {
		target, ok := up.pick(g)
		if !ok {
			t.Fatal("a healthy sibling remains, so pick should succeed")
		}
		if target.raw != "http://b:2" {
			t.Fatalf("pick returned %s, want the healthy backend", target.raw)
		}
	}
}

func TestPickFailsWhenAllOpen(t *testing.T) {
	up := mustUpstream(t, "http://a:1", "http://b:2")
	g := breaker.NewGroup(config.BreakerConfig{
		Enabled: true, WindowSize: 10, WindowMs: 60000, ErrorThreshold: 0.5, CooldownMs: 60000, MinRequests: 5,
	}, metrics.New())
	for i := 0; i < 10; i++ {
		g.Record("http://a:1", false)
		g.Record("http://b:2", false)
	}
	if _, ok := up.pick(g); ok {
		t.Fatal("pick should fail when every backend circuit is open")
	}
}

func TestBackendKeyIgnoresPath(t *testing.T) {
	u, _ := url.Parse("http://backend:8080/some/path?q=1")
	if got := backendKey(u); got != "http://backend:8080" {
		t.Errorf("backendKey = %q, want the scheme and host only", got)
	}
}
