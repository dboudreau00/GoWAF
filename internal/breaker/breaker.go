// Package breaker implements a per-backend circuit breaker over a rolling
// window of request outcomes. It opens when the recent error ratio exceeds a
// threshold, fast-fails while open, then lets a single probe through after a
// cooldown. A healthy probe closes it again.
package breaker

import (
	"sync"
	"time"

	"github.com/dboudreau00/GoWAF/internal/config"
	"github.com/dboudreau00/GoWAF/internal/metrics"
)

type State int

const (
	Closed State = iota
	Open
	HalfOpen
)

func (s State) String() string {
	switch s {
	case Open:
		return "open"
	case HalfOpen:
		return "half-open"
	default:
		return "closed"
	}
}

type breaker struct {
	mu        sync.Mutex
	ring      []sample
	idx       int
	state     State
	openedAt  time.Time
	probedAt  time.Time
	window    time.Duration
	threshold float64
	minReq    int
	cooldown  time.Duration
}

type sample struct {
	at     time.Time // zero while the slot is unused
	failed bool
}

func newBreaker(size int, window time.Duration, threshold float64, minReq int, cooldown time.Duration) *breaker {
	return &breaker{
		ring:      make([]sample, max(size, 1)),
		window:    window,
		threshold: threshold,
		minReq:    minReq,
		cooldown:  cooldown,
		state:     Closed,
	}
}

func (b *breaker) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch b.state {
	case Open:
		if now.Sub(b.openedAt) < b.cooldown {
			return false
		}
		b.state = HalfOpen
		b.probedAt = now
		return true
	case HalfOpen:
		// One probe at a time. A probe that never reports back is given up on
		// after another cooldown, so it cannot wedge the circuit.
		if now.Sub(b.probedAt) < b.cooldown {
			return false
		}
		b.probedAt = now
		return true
	default:
		return true
	}
}

// abandon releases a probe that ended without saying anything about the
// backend, such as a client disconnect. The next request probes again.
func (b *breaker) abandon() State {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state == HalfOpen {
		b.state = Open
	}
	return b.state
}

func (b *breaker) record(ok bool, now time.Time) State {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.ring[b.idx] = sample{at: now, failed: !ok}
	b.idx = (b.idx + 1) % len(b.ring)

	switch {
	case b.state == HalfOpen && ok:
		// A probe is decisive on its own: the window from before the cooldown
		// must not outvote it.
		clear(b.ring)
		b.state = Closed
	case b.state == HalfOpen:
		b.state = Open
		b.openedAt = now
	case b.state == Closed && !ok && b.failing(now):
		b.state = Open
		b.openedAt = now
	}
	return b.state
}

// failing reports whether the recent error ratio is above the threshold. Old
// samples are ignored, so a restart the backend has recovered from is not held
// against it. Only a failure asks this question: a success never opens a circuit.
func (b *breaker) failing(now time.Time) bool {
	recent, fails := 0, 0
	for _, s := range b.ring {
		if s.at.IsZero() || now.Sub(s.at) > b.window {
			continue
		}
		recent++
		if s.failed {
			fails++
		}
	}
	return recent >= b.minReq && float64(fails)/float64(recent) > b.threshold
}

func (b *breaker) currentState() State {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

// Group manages one breaker per backend key.
type Group struct {
	mu       sync.RWMutex
	breakers map[string]*breaker
	cfg      config.BreakerConfig
	m        *metrics.Metrics
}

func NewGroup(cfg config.BreakerConfig, m *metrics.Metrics) *Group {
	return &Group{breakers: map[string]*breaker{}, cfg: cfg, m: m}
}

func (g *Group) get(key string) *breaker {
	g.mu.RLock()
	b := g.breakers[key]
	g.mu.RUnlock()
	if b != nil {
		return b
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if b = g.breakers[key]; b != nil {
		return b
	}
	b = newBreaker(g.cfg.WindowSize, ms(g.cfg.WindowMs), g.cfg.ErrorThreshold, g.cfg.MinRequests, ms(g.cfg.CooldownMs))
	g.breakers[key] = b
	g.m.SetBreakerState(key, b.state.String())
	return b
}

func (g *Group) enabled() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.cfg.Enabled
}

// Allow reports whether a request to the backend should proceed. When the
// breaker is disabled it always allows. A true result must be followed by
// Record or Abandon.
func (g *Group) Allow(key string) bool {
	if !g.enabled() {
		return true
	}
	return g.get(key).allow(time.Now())
}

// Record feeds an outcome for the backend and publishes any state change.
func (g *Group) Record(key string, ok bool) {
	if !g.enabled() {
		return
	}
	g.m.SetBreakerState(key, g.get(key).record(ok, time.Now()).String())
}

// Abandon reports that a request ended without revealing backend health.
func (g *Group) Abandon(key string) {
	if !g.enabled() {
		return
	}
	g.m.SetBreakerState(key, g.get(key).abandon().String())
}

// State returns the current breaker state string for a backend.
func (g *Group) State(key string) string {
	if !g.enabled() {
		return "disabled"
	}
	return g.get(key).currentState().String()
}

// UpdateConfig swaps in new breaker settings. State is kept when nothing
// changed, so an unrelated edit does not reset circuits that are open.
func (g *Group) UpdateConfig(cfg config.BreakerConfig) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if cfg == g.cfg {
		return
	}
	g.cfg = cfg
	g.breakers = map[string]*breaker{}
}

// Retain forgets every backend that is not in keys.
func (g *Group) Retain(keys map[string]bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k := range g.breakers {
		if !keys[k] {
			delete(g.breakers, k)
		}
	}
	g.m.RetainBreakers(keys)
}

func ms(n int) time.Duration { return time.Duration(n) * time.Millisecond }
