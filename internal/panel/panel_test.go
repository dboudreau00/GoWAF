package panel

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/dboudreau00/GoWAF/internal/admission"
	"github.com/dboudreau00/GoWAF/internal/config"
	"github.com/dboudreau00/GoWAF/internal/logstore"
	"github.com/dboudreau00/GoWAF/internal/metrics"
	"github.com/dboudreau00/GoWAF/internal/waf"
)

const password = "correct horse battery"

type bridge struct{ open bool }

func (b *bridge) GetBypass() bool   { return b.open }
func (b *bridge) SetBypass(on bool) { b.open = on }

type fixture struct {
	t      *testing.T
	h      http.Handler
	mgr    *config.Manager
	bridge *bridge
	logger *logstore.Logger
	refuse error
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	t.Setenv("TEST_PANEL_PASS", password)
	cfg := &config.Config{
		Upstreams: []config.UpstreamConfig{{Host: "app.example.com", Target: "http://10.0.0.1"}},
		Panel:     config.PanelConfig{Enabled: true, User: "admin", Pass: "env:TEST_PANEL_PASS"},
		Logging:   config.LoggingConfig{Sink: "none"},
	}
	if err := cfg.Prepare(); err != nil {
		t.Fatal(err)
	}
	logger, err := logstore.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	m := metrics.New()
	f := &fixture{t: t, mgr: config.NewManager("", cfg), bridge: &bridge{}, logger: logger}
	f.h = New(f.mgr, m, f.bridge, admission.New(10, 0, 1000, m), logger, func(c *config.Config) error {
		if f.refuse != nil {
			return f.refuse
		}
		if err := c.Prepare(); err != nil {
			return err
		}
		f.mgr.Store(c)
		return nil
	}).Handler()
	return f
}

func (f *fixture) do(r *http.Request, header ...string) *httptest.ResponseRecorder {
	f.t.Helper()
	r.SetBasicAuth("admin", password)
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w
}

func (f *fixture) get(path string) *httptest.ResponseRecorder {
	return f.do(httptest.NewRequest("GET", path, nil))
}

func (f *fixture) post(path string, form url.Values, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return f.do(r, header...)
}

func TestEveryRouteNeedsALogin(t *testing.T) {
	f := newFixture(t)
	for _, route := range []string{"GET /", "GET /api/stats", "POST /mode", "POST /bridge", "POST /capacity",
		"POST /inspection", "POST /upstreams/add", "POST /upstreams/remove", "GET /nope"} {
		method, path, _ := strings.Cut(route, " ")
		w := httptest.NewRecorder()
		f.h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s without a login = %d, want 401", route, w.Code)
		}
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
	if w.Code != 200 || w.Body.String() != "ok\n" {
		t.Errorf("/healthz = %d %q", w.Code, w.Body)
	}
}

func TestCrossSiteFormsAreRefused(t *testing.T) {
	f := newFixture(t)
	off := url.Values{"mode": {"off"}}
	for name, header := range map[string][]string{
		"fetch metadata": {"Sec-Fetch-Site", "cross-site"},
		"origin only":    {"Origin", "https://evil.example"},
	} {
		if w := f.post("/mode", off, header...); w.Code != http.StatusForbidden {
			t.Errorf("%s: got %d, want 403", name, w.Code)
		}
	}
	if m := f.mgr.Get().WAF.Mode; m != config.ModeBlock {
		t.Fatalf("another site switched the WAF to %q", m)
	}
	if w := f.post("/mode", off, "Sec-Fetch-Site", "same-origin"); w.Code != http.StatusSeeOther {
		t.Errorf("the console's own form got %d, want 303", w.Code)
	}
	if m := f.mgr.Get().WAF.Mode; m != config.ModeOff {
		t.Errorf("mode = %q, want off", m)
	}
}

func TestChangesNeedPOST(t *testing.T) {
	f := newFixture(t)
	if w := f.get("/mode?mode=off"); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /mode = %d, want 405", w.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	f := newFixture(t)
	w := f.get("/")
	csp := w.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "frame-ancestors 'none'", "form-action 'self'", "script-src 'nonce-"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	if w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("headers = %v", w.Header())
	}
	// The policy blocks inline attributes, so the page must not depend on any.
	if body := w.Body.String(); strings.Contains(body, " style=") || strings.Contains(body, " onsubmit=") {
		t.Error("the page uses inline attributes that its own CSP blocks")
	}
	if other := f.get("/").Header().Get("Content-Security-Policy"); other == csp {
		t.Error("the CSP nonce repeats between page views")
	}
}

func TestLoginThrottle(t *testing.T) {
	f := newFixture(t)
	try := func(pass, addr string) int {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = addr
		r.SetBasicAuth("admin", pass)
		w := httptest.NewRecorder()
		f.h.ServeHTTP(w, r)
		return w.Code
	}
	for range throttleLimit {
		if got := try("wrong", "192.0.2.1:1"); got != http.StatusUnauthorized {
			t.Fatalf("got %d, want 401", got)
		}
	}
	if got := try(password, "192.0.2.1:2"); got != http.StatusTooManyRequests {
		t.Errorf("after %d failures got %d, want 429", throttleLimit, got)
	}
	if got := try(password, "192.0.2.2:1"); got != 200 {
		t.Errorf("another address got %d, want 200", got)
	}
}

func TestHostileRequestDataIsEscaped(t *testing.T) {
	f := newFixture(t)
	const evil = `/<script>alert(1)</script>`
	f.logger.Log(logstore.Event{Action: "block", Path: evil, Rules: []waf.Match{{ID: 941100, Msg: evil}}})
	if body := f.get("/").Body.String(); strings.Contains(body, evil) || !strings.Contains(body, "941100") {
		t.Error("a blocked request's path reached the console unescaped, or is missing")
	}
}

func TestConsoleSnapshotAndFallback(t *testing.T) {
	f := newFixture(t)
	const path = "/customer/</script><script>bad()</script>"
	f.logger.Log(logstore.Event{
		Action: "detect", RequestID: "reference-1", Status: 200, Path: path,
		Rules: []waf.Match{{ID: 123456, Msg: "a & b"}, {ID: 654321, Msg: "another rule"}},
	})
	w := f.get("/")
	if w.Code != http.StatusOK {
		t.Fatalf("render: %d %s", w.Code, w.Body.String())
	}
	page := w.Body.String()
	if strings.Contains(page, path) || strings.Contains(page, password) {
		t.Fatal("console exposed unescaped request data or credentials")
	}

	// The initial data must have the same JSON shape as the live endpoint.
	_, script, found := strings.Cut(page, "const initial = ")
	if !found {
		t.Fatal("missing initial snapshot")
	}
	var snapshot stats
	if err := json.NewDecoder(strings.NewReader(script)).Decode(&snapshot); err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Recent) != 1 || snapshot.Recent[0].Path != path || len(snapshot.Recent[0].Rules) != 2 {
		t.Errorf("initial matches = %+v", snapshot.Recent)
	}

	// Without JavaScript, operators still need the reference and contributing rules.
	_, fallback, _ := strings.Cut(page, `id="matches"`)
	fallback, _, _ = strings.Cut(fallback, "</noscript>")
	for _, want := range []string{"reference-1", "123456", "654321", "a &amp; b"} {
		if !strings.Contains(fallback, want) {
			t.Errorf("fallback is missing %q", want)
		}
	}
}

func TestEdits(t *testing.T) {
	f := newFixture(t)
	f.post("/capacity", url.Values{"maxConcurrent": {"42"}, "queueSize": {"0"}, "queueTimeoutMs": {"1500"}})
	f.post("/inspection", url.Values{"inspectResponseBody": {"on"}})
	f.post("/upstreams/add", url.Values{"host": {"api.example.com"}, "target": {"http://10.0.0.2, http://10.0.0.3"}})
	c := f.mgr.Get()
	if c.Admission != (config.AdmissionConfig{MaxConcurrent: 42, QueueSize: 0, QueueTimeoutMs: 1500}) {
		t.Errorf("admission = %+v", c.Admission)
	}
	if c.WAF.InspectBody || !c.WAF.InspectResponse || !c.WAF.InspectResponseBody {
		t.Errorf("inspection = %+v", c.WAF)
	}
	if len(c.Upstreams) != 2 || len(c.Upstreams[1].Backends()) != 2 {
		t.Errorf("upstreams = %+v", c.Upstreams)
	}
	f.post("/upstreams/remove", url.Values{"host": {"API.example.com"}})
	if n := len(f.mgr.Get().Upstreams); n != 1 {
		t.Errorf("%d upstreams after removing one, want 1", n)
	}

	f.post("/bridge", url.Values{"open": {"true"}})
	if !f.bridge.open {
		t.Error("the bridge should be open")
	}
}

func TestRefusedEditChangesNothingAndSaysWhy(t *testing.T) {
	f := newFixture(t)
	for path, form := range map[string]url.Values{
		"/mode":             {"mode": {"maybe"}},
		"/capacity":         {"maxConcurrent": {"0"}, "queueSize": {"1"}, "queueTimeoutMs": {"1"}},
		"/upstreams/add":    {"host": {"app.example.com"}, "target": {"http://10.0.0.9"}},
		"/upstreams/remove": {"host": {"app.example.com"}},
	} {
		before := f.mgr.Get()
		f.post(path, form)
		if f.mgr.Get() != before {
			t.Errorf("%s: a refused edit was applied", path)
		}
		if !strings.Contains(f.get("/").Body.String(), `class="notice"`) {
			t.Errorf("%s: no notice shown", path)
		}
		if strings.Contains(f.get("/").Body.String(), `class="notice"`) {
			t.Errorf("%s: the notice should show once", path)
		}
	}
	f.refuse = errors.New("disk is full")
	f.post("/mode", url.Values{"mode": {"detect"}})
	if !strings.Contains(f.get("/").Body.String(), "disk is full") {
		t.Error("the reason should reach the operator")
	}
}

func TestConcurrentEditsAreNotLost(t *testing.T) {
	f := newFixture(t)
	var wg sync.WaitGroup
	for _, h := range []string{"a", "b", "c", "d", "e", "f"} {
		wg.Go(func() {
			f.post("/upstreams/add", url.Values{"host": {h + ".example.com"}, "target": {"http://10.0.0.2"}})
		})
	}
	wg.Wait()
	if n := len(f.mgr.Get().Upstreams); n != 7 {
		t.Errorf("%d upstreams, want 7", n)
	}
}

func TestStats(t *testing.T) {
	f := newFixture(t)
	var s map[string]any
	if err := json.Unmarshal(f.get("/api/stats").Body.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"total", "blocked", "limit", "queueCap", "mode", "bridge", "logsDropped", "recent", "recentVerdicts"} {
		if _, ok := s[k]; !ok {
			t.Errorf("stats lack %q", k)
		}
	}
}
