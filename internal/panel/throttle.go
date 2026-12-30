package panel

import (
	"sync"
	"time"
)

const (
	throttleLimit  = 10
	throttleWindow = 5 * time.Minute
	throttleMaxIPs = 1024
)

// throttle limits failed logins per address.
type throttle struct {
	mu    sync.Mutex
	fails map[string]failures
}

type failures struct {
	n     int
	since time.Time
}

func (t *throttle) blocked(ip string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	f, ok := t.fails[ip]
	return ok && f.n >= throttleLimit && time.Since(f.since) < throttleWindow
}

func (t *throttle) fail(ip string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.fails == nil {
		t.fails = map[string]failures{}
	}
	if len(t.fails) >= throttleMaxIPs {
		for k, f := range t.fails {
			if time.Since(f.since) >= throttleWindow {
				delete(t.fails, k)
			}
		}
	}
	f, known := t.fails[ip]
	if !known && len(t.fails) >= throttleMaxIPs {
		return
	}
	if !known || time.Since(f.since) >= throttleWindow {
		f = failures{since: time.Now()}
	}
	f.n++
	t.fails[ip] = f
}
