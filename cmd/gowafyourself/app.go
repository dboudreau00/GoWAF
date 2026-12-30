package main

import (
	"fmt"
	"log"
	"reflect"
	"sync"

	"github.com/dboudreau00/GoWAF/internal/admission"
	"github.com/dboudreau00/GoWAF/internal/breaker"
	"github.com/dboudreau00/GoWAF/internal/config"
	"github.com/dboudreau00/GoWAF/internal/logstore"
	"github.com/dboudreau00/GoWAF/internal/metrics"
	"github.com/dboudreau00/GoWAF/internal/proxy"
	"github.com/dboudreau00/GoWAF/internal/waf"
)

// app holds the live components that a config change is applied to.
type app struct {
	mgr     *config.Manager
	metrics *metrics.Metrics
	logger  *logstore.Logger
	admit   *admission.Controller
	breaker *breaker.Group
	dp      *proxy.DataPlane
	certs   certSource // nil when TLS is off

	mu       sync.Mutex // serializes apply
	engineFP string
}

func newApp(path string, cfg *config.Config) (*app, error) {
	engine, err := waf.New(cfg.WAF)
	if err != nil {
		return nil, err
	}
	certs, err := newCertSource(cfg)
	if err != nil {
		return nil, fmt.Errorf("tls: %w", err)
	}
	logger, err := logstore.New(cfg.Logging)
	if err != nil {
		return nil, err
	}
	m := metrics.New()
	a := &app{
		mgr:      config.NewManager(path, cfg),
		metrics:  m,
		logger:   logger,
		admit:    admission.New(cfg.Admission.MaxConcurrent, cfg.Admission.QueueSize, cfg.Admission.QueueTimeoutMs, m),
		breaker:  breaker.NewGroup(cfg.Breaker, m),
		certs:    certs,
		engineFP: waf.Fingerprint(cfg.WAF),
	}
	if a.dp, err = proxy.NewDataPlane(a.mgr, m, a.admit, a.breaker, engine, logger); err != nil {
		_ = logger.Close()
		return nil, err
	}
	return a, nil
}

// apply puts a new config into effect. SIGHUP and the console both go through
// it. Everything that can fail runs before anything is changed or saved, so a
// bad config leaves the running one, and the file, as they were.
func (a *app) apply(next *config.Config, persist bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if err := next.Prepare(); err != nil {
		return err
	}
	var engine *waf.Engine
	fp := waf.Fingerprint(next.WAF)
	if fp != a.engineFP {
		var err error
		if engine, err = waf.New(next.WAF); err != nil {
			return err
		}
	}
	if a.certs != nil {
		if err := a.certs.update(next); err != nil {
			return fmt.Errorf("tls: %w", err)
		}
	}
	if persist {
		if err := config.Save(a.mgr.Path(), next); err != nil {
			return err
		}
	}

	prev := a.mgr.Get()
	a.mgr.Store(next)
	a.breaker.UpdateConfig(next.Breaker)
	if err := a.admit.SetLimit(next.Admission.MaxConcurrent); err != nil {
		return err
	}
	a.admit.SetQueue(next.Admission.QueueSize, next.Admission.QueueTimeoutMs)
	if engine != nil {
		a.dp.SetEngine(engine)
		a.engineFP = fp
		log.Printf("gowafyourself: rule engine rebuilt")
	}
	if needsRestart(prev, next) {
		log.Printf("gowafyourself: listen, tls, timeouts, logging and panel.enabled changes take effect after a restart")
	}
	return a.dp.Rebuild()
}

// needsRestart reports whether settings differ that are only read at startup.
func needsRestart(a, b *config.Config) bool {
	static := func(c *config.Config) any {
		l, t, g := c.Listen, c.Timeouts, c.Logging
		l.TrustedProxies, t.ReadBodyMs, g.RedactParams = nil, 0, nil // these are live
		return []any{l, t, g, c.TLS, c.Panel.Enabled}
	}
	return !reflect.DeepEqual(static(a), static(b))
}
