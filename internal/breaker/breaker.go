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
	ring      []uint8 // 0=ok, 1=fail
	idx       int
	filled    int
	fails     int
	state     State
	openedAt  time.Time
	probedAt  time.Time
	size      int
	threshold float64
	minReq    int
	cooldown  time.Duration
}

func newBreaker(size int, threshold float64, minReq int, cooldown time.Duration) *breaker {
	if size < 1 {
		size = 1
	}
	return &breaker{
		ring:      make([]uint8, size),
		size:      size,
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

	var v uint8
	if !ok {
		v = 1
	}
	b.fails += int(v) - int(b.ring[b.idx])
	b.ring[b.idx] = v
	b.idx = (b.idx + 1) % b.size
	if b.filled < b.size {
		b.filled++
	}

	// A probe is decisive on its own: the window from before the cooldown must
	// not outvote it.
	if b.state == HalfOpen {
		if ok {
			b.reset()
			b.state = Closed
		} else {
			b.state = Open
			b.openedAt = now
		}
		return b.state
	}

	if b.state == Closed && b.filled >= b.minReq {
		if float64(b.fails)/float64(b.filled) > b.threshold {
			b.state = Open
			b.openedAt = now
		}
	}
	return b.state
}

func (b *breaker) reset() {
	for i := range b.ring {
		b.ring[i] = 0
	}
	b.idx, b.filled, b.fails = 0, 0, 0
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
	b = newBreaker(g.cfg.WindowSize, g.cfg.ErrorThreshold, g.cfg.MinRequests,
		time.Duration(g.cfg.CooldownMs)*time.Millisecond)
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
