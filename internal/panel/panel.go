// Package panel is the control console, served on its own port, for watching
// decisions and changing settings live.
package panel

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"log"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/dboudreau00/GoWAF/internal/config"
	"github.com/dboudreau00/GoWAF/internal/logstore"
	"github.com/dboudreau00/GoWAF/internal/metrics"
)

//go:embed console.html console.css console.js
var consoleFiles embed.FS

// BypassController is the slice of the data plane needed to work the bridge.
type BypassController interface {
	GetBypass() bool
	SetBypass(bool)
}

// CapacityReader reports admission control occupancy.
type CapacityReader interface {
	Stats() (inflight, waiting, limit, queueCap int)
}

// ApplyFunc validates, persists and activates a config, or changes nothing.
type ApplyFunc func(*config.Config) error

type Panel struct {
	mgr      *config.Manager
	metrics  *metrics.Metrics
	bypass   BypassController
	capacity CapacityReader
	logger   *logstore.Logger
	apply    ApplyFunc
	tmpl     *template.Template
	throttle throttle

	mu     sync.Mutex // serializes edits, so concurrent ones cannot undo each other
	notice string     // shown once, on the next page view
}

func New(mgr *config.Manager, m *metrics.Metrics, bypass BypassController,
	capacity CapacityReader, logger *logstore.Logger, apply ApplyFunc) *Panel {
	return &Panel{
		mgr:      mgr,
		metrics:  m,
		bypass:   bypass,
		capacity: capacity,
		logger:   logger,
		apply:    apply,
		tmpl:     template.Must(template.ParseFS(consoleFiles, "console.html", "console.css", "console.js")),
	}
}

const maxFormBytes = 64 << 10

// Handler returns the console. Everything but /healthz requires a login.
func (p *Panel) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", p.handleConsole)
	mux.HandleFunc("GET /api/stats", p.handleStats)
	mux.HandleFunc("POST /mode", p.handleMode)
	mux.HandleFunc("POST /bridge", p.handleBridge)
	mux.HandleFunc("POST /capacity", p.handleCapacity)
	mux.HandleFunc("POST /inspection", p.handleInspection)
	mux.HandleFunc("POST /upstreams/add", p.handleAddUpstream)
	mux.HandleFunc("POST /upstreams/remove", p.handleRemoveUpstream)

	// Browsers attach Basic credentials to requests other sites start, so the
	// login alone does not show that the operator meant to send a form.
	guarded := p.auth(http.NewCrossOriginProtection().Handler(mux))

	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	root.Handle("/", http.MaxBytesHandler(guarded, maxFormBytes))
	return secureHeaders(root)
}

func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (p *Panel) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := p.mgr.Get().Panel
		if cfg.User == "" || cfg.Password() == "" {
			http.Error(w, "Set panel.user and panel.pass in the config file to use the console.",
				http.StatusServiceUnavailable)
			return
		}
		ip := remoteIP(r)
		if p.throttle.blocked(ip) {
			w.Header().Set("Retry-After", strconv.Itoa(int(throttleWindow.Seconds())))
			http.Error(w, "Too many failed logins. Try again later.", http.StatusTooManyRequests)
			return
		}
		user, pass, sent := r.BasicAuth()
		if !sent || !equal(user, cfg.User) || !equal(pass, cfg.Password()) {
			if sent {
				p.throttle.fail(ip)
				log.Printf("console: failed login from %s", ip)
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="GoWAFyourself", charset="UTF-8"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// equal compares in constant time. Hashing first hides the length as well.
func equal(a, b string) bool {
	ha, hb := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

type stats struct {
	metrics.Snapshot
	LogsDropped int64            `json:"logsDropped"`
	Limit       int              `json:"limit"`
	QueueCap    int              `json:"queueCap"`
	Mode        string           `json:"mode"`
	Bridge      bool             `json:"bridge"`
	Recent      []logstore.Event `json:"recent"`
}

func (p *Panel) stats() stats {
	inflight, waiting, limit, queueCap := p.capacity.Stats()
	s := stats{
		Snapshot:    p.metrics.Snapshot(),
		LogsDropped: p.logger.Dropped(),
		Limit:       limit,
		QueueCap:    queueCap,
		Mode:        p.mgr.Get().WAF.Mode,
		Bridge:      p.bypass.GetBypass(),
		Recent:      p.logger.Recent(),
	}
	s.Inflight, s.Queued = int64(inflight), int64(waiting)
	return s
}

func (p *Panel) handleConsole(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	notice := p.notice
	p.notice = ""
	p.mu.Unlock()

	nonce := rand.Text()
	data := struct {
		S      stats
		Cfg    *config.Config
		Notice string
		Nonce  string
	}{p.stats(), p.mgr.Get(), notice, nonce}

	var page bytes.Buffer
	if err := p.tmpl.Execute(&page, data); err != nil {
		log.Printf("console: render: %v", err)
		http.Error(w, "The console could not be rendered.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; form-action 'self'; "+
		"base-uri 'none'; frame-ancestors 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'")
	_, _ = page.WriteTo(w)
}

func (p *Panel) handleStats(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(p.stats())
}

func (p *Panel) handleMode(w http.ResponseWriter, r *http.Request) {
	mode := r.FormValue("mode")
	p.update(w, r, "WAF mode set to "+mode+".", func(c *config.Config) error {
		if mode == "" {
			return errors.New("Mode must be block, detect, or off.")
		}
		c.WAF.Mode = mode
		return nil
	})
}

func (p *Panel) handleBridge(w http.ResponseWriter, r *http.Request) {
	open := r.FormValue("open") == "true"
	p.bypass.SetBypass(open)
	notice := "Bridge closed. The WAF is inline again."
	if open {
		notice = "Bridge open. Traffic is passing through without inspection."
	}
	p.done(w, r, notice)
}

func (p *Panel) handleCapacity(w http.ResponseWriter, r *http.Request) {
	p.update(w, r, "Capacity updated. In-flight requests were not interrupted.", func(c *config.Config) error {
		for name, dst := range map[string]*int{
			"maxConcurrent":  &c.Admission.MaxConcurrent,
			"queueSize":      &c.Admission.QueueSize,
			"queueTimeoutMs": &c.Admission.QueueTimeoutMs,
		} {
			n, err := strconv.Atoi(strings.TrimSpace(r.FormValue(name)))
			if err != nil || n < 0 || (n == 0 && name != "queueSize") {
				return errors.New("Capacity values must be whole numbers above zero. Only the queue depth may be zero.")
			}
			*dst = n
		}
		return nil
	})
}

func (p *Panel) handleInspection(w http.ResponseWriter, r *http.Request) {
	p.update(w, r, "Inspection settings updated.", func(c *config.Config) error {
		c.WAF.InspectBody = r.FormValue("inspectBody") == "on"
		c.WAF.InspectResponse = r.FormValue("inspectResponse") == "on"
		c.WAF.InspectResponseBody = r.FormValue("inspectResponseBody") == "on"
		return nil
	})
}

func (p *Panel) handleAddUpstream(w http.ResponseWriter, r *http.Request) {
	host := strings.TrimSpace(r.FormValue("host"))
	targets := strings.FieldsFunc(r.FormValue("target"), func(r rune) bool { return r == ',' || r == ' ' })
	p.update(w, r, "Added "+host+".", func(c *config.Config) error {
		if host == "" || len(targets) == 0 {
			return errors.New("Add an upstream by entering both a host and a target.")
		}
		up := config.UpstreamConfig{Host: host, Target: targets[0]}
		if len(targets) > 1 {
			up = config.UpstreamConfig{Host: host, Targets: targets}
		}
		c.Upstreams = append(slices.Clone(c.Upstreams), up)
		return nil
	})
}

func (p *Panel) handleRemoveUpstream(w http.ResponseWriter, r *http.Request) {
	host := strings.TrimSpace(r.FormValue("host"))
	p.update(w, r, "Removed "+host+".", func(c *config.Config) error {
		c.Upstreams = slices.DeleteFunc(slices.Clone(c.Upstreams), func(u config.UpstreamConfig) bool {
			return strings.EqualFold(u.Host, host)
		})
		return nil
	})
}

// update edits a copy of the live config and applies it.
func (p *Panel) update(w http.ResponseWriter, r *http.Request, notice string, edit func(*config.Config) error) {
	p.mu.Lock()
	next := *p.mgr.Get()
	err := edit(&next)
	if err == nil {
		err = p.apply(&next)
	}
	p.mu.Unlock()
	if err != nil {
		log.Printf("console: %s from %s refused: %v", r.URL.Path, remoteIP(r), err)
		p.redirect(w, r, err.Error())
		return
	}
	p.done(w, r, notice)
}

// done records the change in the service log, which is the audit trail.
func (p *Panel) done(w http.ResponseWriter, r *http.Request, notice string) {
	log.Printf("console: %q by %q from %s", notice, p.mgr.Get().Panel.User, remoteIP(r))
	p.redirect(w, r, notice)
}

func (p *Panel) redirect(w http.ResponseWriter, r *http.Request, notice string) {
	p.mu.Lock()
	p.notice = notice
	p.mu.Unlock()
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
