package breaker

import (
	"sync"
	"testing"
	"time"

	"github.com/dboudreau00/GoWAF/internal/config"
	"github.com/dboudreau00/GoWAF/internal/metrics"
)

func testConfig() config.BreakerConfig {
	return config.BreakerConfig{
		Enabled:        true,
		WindowSize:     10,
		WindowMs:       60_000,
		ErrorThreshold: 0.5,
		CooldownMs:     50,
		MinRequests:    5,
	}
}

const backend = "http://127.0.0.1:3000"

func newGroup(t *testing.T, cfg config.BreakerConfig) *Group {
	t.Helper()
	return NewGroup(cfg, metrics.New())
}

func TestClosedWhileHealthy(t *testing.T) {
	g := newGroup(t, testConfig())
	for i := 0; i < 20; i++ {
		if !g.Allow(backend) {
			t.Fatalf("healthy backend should be allowed (iteration %d)", i)
		}
		g.Record(backend, true)
	}
	if got := g.State(backend); got != "closed" {
		t.Fatalf("state = %q, want closed", got)
	}
}

func TestOpensOnSustainedFailure(t *testing.T) {
	g := newGroup(t, testConfig())
	for i := 0; i < 10; i++ {
		g.Record(backend, false)
	}
	if got := g.State(backend); got != "open" {
		t.Fatalf("state = %q, want open after sustained failure", got)
	}
	if g.Allow(backend) {
		t.Fatal("an open breaker must fast-fail during cooldown")
	}
}

func TestMinRequestsGuard(t *testing.T) {
	g := newGroup(t, testConfig())
	// Below MinRequests the breaker must not trip, even at a 100% error rate.
	for i := 0; i < 4; i++ {
		g.Record(backend, false)
	}
	if got := g.State(backend); got != "closed" {
		t.Fatalf("state = %q, want closed below the minimum sample count", got)
	}
}

func TestIsolatedErrorDoesNotTrip(t *testing.T) {
	cfg := testConfig()
	cfg.WindowSize = 20
	g := newGroup(t, cfg)
	for i := 0; i < 20; i++ {
		g.Record(backend, i != 7) // one blip in an otherwise healthy window
	}
	if got := g.State(backend); got != "closed" {
		t.Fatalf("state = %q, want closed; an isolated error must not trip it", got)
	}
}

// A successful probe must close the breaker outright, even though the window
// from before the cooldown is still full of failures.
func TestHalfOpenProbeCloses(t *testing.T) {
	g := newGroup(t, testConfig())
	for i := 0; i < 10; i++ {
		g.Record(backend, false)
	}
	if g.State(backend) != "open" {
		t.Fatal("precondition: breaker should be open")
	}

	time.Sleep(70 * time.Millisecond) // outlast the 50ms cooldown

	if !g.Allow(backend) {
		t.Fatal("a probe should be permitted once the cooldown elapses")
	}
	if got := g.State(backend); got != "half-open" {
		t.Fatalf("state = %q, want half-open after the cooldown", got)
	}

	g.Record(backend, true)
	if got := g.State(backend); got != "closed" {
		t.Fatalf("state = %q, want closed; a healthy probe must re-close the breaker "+
			"despite the stale failure window", got)
	}
}

func TestBackendsAreIsolated(t *testing.T) {
	g := newGroup(t, testConfig())
	const sick = "http://127.0.0.1:3001"
	for i := 0; i < 10; i++ {
		g.Record(sick, false)
		g.Record(backend, true)
	}
	if g.State(sick) != "open" {
		t.Fatal("the failing backend should be open")
	}
	if got := g.State(backend); got != "closed" {
		t.Fatalf("healthy backend state = %q; one sick backend must not condemn its siblings", got)
	}
	if !g.Allow(backend) {
		t.Fatal("the healthy backend should still accept traffic")
	}
}

func TestDisabledAlwaysAllows(t *testing.T) {
	cfg := testConfig()
	cfg.Enabled = false
	g := newGroup(t, cfg)
	for i := 0; i < 50; i++ {
		g.Record(backend, false)
		if !g.Allow(backend) {
			t.Fatal("a disabled breaker must never block")
		}
	}
	if got := g.State(backend); got != "disabled" {
		t.Fatalf("state = %q, want disabled", got)
	}
}

func TestAbandonIsNotAFailure(t *testing.T) {
	g := newGroup(t, testConfig())
	for range 50 {
		g.Allow(backend)
		g.Abandon(backend)
	}
	if got := g.State(backend); got != "closed" {
		t.Fatalf("state = %q, want closed", got)
	}
}

func TestUpdateConfig(t *testing.T) {
	g := newGroup(t, testConfig())
	for range 10 {
		g.Record(backend, false)
	}
	g.UpdateConfig(testConfig())
	if got := g.State(backend); got != "open" {
		t.Fatalf("state = %q, want open: an unchanged config must not reset circuits", got)
	}
	cfg := testConfig()
	cfg.WindowSize = 20
	g.UpdateConfig(cfg)
	if got := g.State(backend); got != "closed" {
		t.Fatalf("state = %q, want closed after new settings", got)
	}
}

func TestRetainForgetsRemovedBackends(t *testing.T) {
	m := metrics.New()
	g := NewGroup(testConfig(), m)
	g.Record(backend, true)
	g.Record("http://gone", true)
	g.Retain(map[string]bool{backend: true})
	if got := m.Snapshot().Breakers; len(got) != 1 || got[backend] != "closed" {
		t.Fatalf("breakers = %v, want only %s", got, backend)
	}
}

func TestConcurrentUse(t *testing.T) {
	g := newGroup(t, testConfig())
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for n := range 200 {
				if g.Allow(backend) {
					g.Record(backend, n%3 == 0)
				}
				cfg := testConfig()
				cfg.WindowSize = 10 + i
				g.UpdateConfig(cfg)
				g.State(backend)
			}
		})
	}
	wg.Wait()
}

// tripped returns an open breaker and the time its cooldown ends. These tests
// pass the time in, so a slow machine cannot change their outcome.
func tripped(t *testing.T) (b *breaker, probeAt time.Time) {
	t.Helper()
	b = newBreaker(10, time.Minute, 0.5, 5, time.Minute)
	now := time.Now()
	for range 10 {
		b.record(false, now)
	}
	if b.currentState() != Open || b.allow(now.Add(59*time.Second)) {
		t.Fatal("precondition: the breaker should be open and cooling down")
	}
	return b, now.Add(time.Minute)
}

// A backend that failed while it restarted, and works again, must stay in use.
func TestRecoveredBackendIsNotPunished(t *testing.T) {
	b := newBreaker(50, 30*time.Second, 0.5, 20, time.Minute)
	now := time.Now()
	for range 11 {
		b.record(false, now)
	}
	for i := range 40 {
		if got := b.record(true, now); got != Closed {
			t.Fatalf("the circuit opened on success %d", i+1)
		}
	}

	b = newBreaker(50, 30*time.Second, 0.5, 20, time.Minute)
	for range 19 {
		b.record(false, now)
	}
	if got := b.record(false, now.Add(31*time.Second)); got != Closed {
		t.Fatal("one new failure opened the circuit on the strength of old ones")
	}
	for range 19 {
		b.record(false, now.Add(32*time.Second))
	}
	if got := b.currentState(); got != Open {
		t.Fatalf("state = %v, want open after 20 recent failures", got)
	}
}

func TestHalfOpenFailureReopens(t *testing.T) {
	b, now := tripped(t)
	if !b.allow(now) {
		t.Fatal("probe should be permitted")
	}
	if got := b.record(false, now); got != Open {
		t.Fatalf("state = %v, want open after a failed probe", got)
	}
	if b.allow(now.Add(59 * time.Second)) {
		t.Fatal("a failed probe must restart the cooldown")
	}
}

func TestHalfOpenAllowsOneProbe(t *testing.T) {
	b, now := tripped(t)
	allowed := 0
	for range 100 {
		if b.allow(now) {
			allowed++
		}
	}
	if allowed != 1 {
		t.Fatalf("%d requests reached a backend that is being probed, want 1", allowed)
	}
	if !b.allow(now.Add(time.Minute)) {
		t.Fatal("a probe that never reports back should be replaced after another cooldown")
	}
}

func TestAbandonedProbeIsRetried(t *testing.T) {
	b, now := tripped(t)
	if !b.allow(now) {
		t.Fatal("probe should be permitted")
	}
	if got := b.abandon(); got != Open {
		t.Fatalf("state = %v, want open: an abandoned probe proves nothing", got)
	}
	if !b.allow(now) {
		t.Fatal("the next request should probe right away")
	}
}
