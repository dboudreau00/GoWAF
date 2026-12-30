package proxy

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dboudreau00/GoWAF/internal/admission"
	"github.com/dboudreau00/GoWAF/internal/breaker"
	"github.com/dboudreau00/GoWAF/internal/config"
	"github.com/dboudreau00/GoWAF/internal/logstore"
	"github.com/dboudreau00/GoWAF/internal/metrics"
	"github.com/dboudreau00/GoWAF/internal/waf"
)

const testHost = "app.example.com"

// Compiling the CRS takes a moment, so tests with the same rules share it.
var (
	enginesMu sync.Mutex
	engines   = map[string]*waf.Engine{}
)

func engineFor(t testing.TB, cfg config.WAFConfig) *waf.Engine {
	t.Helper()
	enginesMu.Lock()
	defer enginesMu.Unlock()
	fp := waf.Fingerprint(cfg)
	if e := engines[fp]; e != nil {
		return e
	}
	e, err := waf.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	engines[fp] = e
	return e
}

type rig struct {
	t       testing.TB
	dp      *DataPlane
	url     string
	metrics *metrics.Metrics
	breaker *breaker.Group
	logger  *logstore.Logger
	logPath string
	active  atomic.Int64 // requests inside the data plane, logging included
}

// newRig starts a data plane in front of backend. edit may adjust the config.
func newRig(t testing.TB, backend http.HandlerFunc, edit func(*config.Config)) *rig {
	t.Helper()
	be := httptest.NewServer(backend)
	t.Cleanup(be.Close)

	cfg := &config.Config{Upstreams: []config.UpstreamConfig{{Host: testHost, Target: be.URL}}}
	cfg.WAF.InspectBody = true
	cfg.Breaker.Enabled = true
	cfg.Logging.DiskPath = filepath.Join(t.TempDir(), "events.jsonl")
	if edit != nil {
		edit(cfg)
	}
	if err := cfg.Prepare(); err != nil {
		t.Fatal(err)
	}
	logger, err := logstore.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	m := metrics.New()
	br := breaker.NewGroup(cfg.Breaker, m)
	admit := admission.New(cfg.Admission.MaxConcurrent, cfg.Admission.QueueSize, cfg.Admission.QueueTimeoutMs, m)
	dp, err := NewDataPlane(config.NewManager("", cfg), m, admit, br, engineFor(t, cfg.WAF), logger)
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, dp: dp, metrics: m, breaker: br, logger: logger, logPath: cfg.Logging.DiskPath}
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.active.Add(1)
		defer r.active.Add(-1)
		dp.ServeHTTP(w, req)
	}))
	r.url = front.URL
	t.Cleanup(func() {
		front.CloseClientConnections()
		front.Close()
		_ = logger.Close()
	})
	return r
}

func okBackend(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	_, _ = io.WriteString(w, "ok")
}

// send makes a request that looks like a browser's and returns status and body.
func (r *rig) send(method, path, contentType, body string, header ...string) (int, string) {
	r.t.Helper()
	req, err := http.NewRequest(method, r.url+path, strings.NewReader(body))
	if err != nil {
		r.t.Fatal(err)
	}
	req.Host = testHost
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Accept", "*/*")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (r *rig) wantStatus(want int, method, path, contentType, body string) {
	r.t.Helper()
	if got, text := r.send(method, path, contentType, body); got != want {
		r.t.Errorf("%s %.80s = %d %q, want %d", method, path, got, text, want)
	}
}

// raw writes bytes that net/http would refuse to send and returns the status line.
func (r *rig) raw(request string) string {
	r.t.Helper()
	c := r.dial()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(c, strings.ReplaceAll(request, "\n", "\r\n"))
	b, _ := io.ReadAll(c)
	line, _, _ := strings.Cut(string(b), "\r\n")
	return line
}

func (r *rig) dial() net.Conn {
	r.t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(r.url, "http://"))
	if err != nil {
		r.t.Fatal(err)
	}
	return c
}

// events closes the log and returns what was written.
func (r *rig) events() []logstore.Event {
	r.t.Helper()
	waitFor(r.t, "requests to finish", func() bool { return r.active.Load() == 0 })
	_ = r.logger.Close()
	b, err := os.ReadFile(r.logPath)
	if err != nil {
		r.t.Fatal(err)
	}
	var out []logstore.Event
	dec := json.NewDecoder(strings.NewReader(string(b)))
	for dec.More() {
		var e logstore.Event
		if err := dec.Decode(&e); err != nil {
			r.t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

func waitFor(t testing.TB, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

const (
	form       = "application/x-www-form-urlencoded"
	sqliQuery  = "/?id=1%27%20OR%20%271%27%3D%271%27%20UNION%20SELECT%20password%20FROM%20users--%20-"
	attackBody = "q=<script>alert(document.cookie)</script>' UNION SELECT password FROM users-- -"
	rawHeaders = "Host: " + testHost + "\nUser-Agent: Mozilla/5.0\nAccept: */*\nConnection: close\n"
)

func TestBlocksAttacksAndPassesNormalTraffic(t *testing.T) {
	t.Parallel()
	r := newRig(t, okBackend, func(c *config.Config) {
		c.WAF.AllowedMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
	})
	r.wantStatus(403, "GET", sqliQuery, "", "")
	r.wantStatus(403, "GET", "/?q=%3Cscript%3Ealert(1)%3C/script%3E", "", "")
	r.wantStatus(403, "GET", "/?f=../../../../etc/passwd", "", "")
	r.wantStatus(403, "POST", "/", form, "cmd=;cat+/etc/passwd")
	r.wantStatus(403, "POST", "/", "application/json", `{"q":"1' UNION SELECT password FROM users-- -"}`)

	r.wantStatus(200, "GET", "/products?category=books&sort=price&page=2", "", "")
	r.wantStatus(200, "POST", "/login", form, "user=alice&remember=on")
	r.wantStatus(200, "PUT", "/api/items/1", "application/json", `{"name":"Desk lamp","price":39.5}`)
	r.wantStatus(200, "PATCH", "/api/items/1", "application/json", `{"price":35}`)
	r.wantStatus(200, "DELETE", "/api/items/1", "", "")
}

// The attack rules live in the body phase, which has to run without a body.
func TestQueryIsInspectedWithBodyInspectionOff(t *testing.T) {
	t.Parallel()
	r := newRig(t, okBackend, func(c *config.Config) { c.WAF.InspectBody = false })
	r.wantStatus(403, "GET", sqliQuery, "", "")
	r.wantStatus(200, "GET", "/", "", "")
}

// A malformed chunk used to count as an engine failure, which failed open and
// forwarded the attack in front of it.
func TestMalformedBodyIsRefused(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{config.ModeBlock, config.ModeDetect} {
		var reached atomic.Bool
		r := newRig(t, func(http.ResponseWriter, *http.Request) { reached.Store(true) }, func(c *config.Config) {
			c.WAF.Mode = mode
			c.WAF.FailOpen = true
		})
		got := r.raw(fmt.Sprintf("POST / HTTP/1.1\n%sContent-Type: %s\nTransfer-Encoding: chunked\n\n%x\n%s\nZZ\n\n",
			rawHeaders, form, len(attackBody), attackBody))
		if !strings.Contains(got, "400") {
			t.Errorf("%s mode: got %q, want 400", mode, got)
		}
		if reached.Load() {
			t.Errorf("%s mode: the backend received a request with a malformed body", mode)
		}
	}
}

func TestOversizedBody(t *testing.T) {
	t.Parallel()
	padded := "pad=" + strings.Repeat("a", 4096) + "&" + attackBody
	var got atomic.Int64
	count := func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		got.Store(n)
	}
	limit := func(action, mode string) func(*config.Config) {
		return func(c *config.Config) {
			c.WAF.MaxBodyBytes, c.WAF.BodyLimitAction, c.WAF.Mode = 1024, action, mode
		}
	}

	r := newRig(t, count, limit("", config.ModeBlock))
	r.wantStatus(413, "POST", "/", form, padded)
	r.wantStatus(200, "POST", "/", form, strings.Repeat("a", 1024)) // exactly at the limit
	if got.Load() != 1024 {
		t.Errorf("backend received %d bytes, want 1024", got.Load())
	}

	// Both of these forward by design, and then must forward all of it.
	for _, r := range []*rig{
		newRig(t, count, limit(config.BodyLimitPartial, config.ModeBlock)),
		newRig(t, count, limit("", config.ModeDetect)),
	} {
		got.Store(0)
		r.wantStatus(200, "POST", "/", form, padded)
		if got.Load() != int64(len(padded)) {
			t.Errorf("backend received %d bytes, want all %d", got.Load(), len(padded))
		}
	}
}

func TestStalledUploadReleasesItsSlot(t *testing.T) {
	t.Parallel()
	r := newRig(t, okBackend, func(c *config.Config) {
		c.Admission = config.AdmissionConfig{MaxConcurrent: 1, QueueSize: 1, QueueTimeoutMs: 5000}
		c.Timeouts.ReadBodyMs = 200
	})
	c := r.dial()
	defer c.Close()
	_, _ = io.WriteString(c, strings.ReplaceAll("POST / HTTP/1.1\n"+rawHeaders+"Content-Type: "+form+"\nContent-Length: 1000\n\na=", "\n", "\r\n"))
	waitFor(t, "the upload to take the slot", func() bool { return r.metrics.Snapshot().Inflight == 1 })
	r.wantStatus(200, "GET", "/", "", "")
	b, _ := io.ReadAll(c)
	if !strings.Contains(string(b), "408") {
		t.Errorf("stalled client got %.40q, want 408", b)
	}
}

func TestClientAbortsDoNotTripTheBreaker(t *testing.T) {
	t.Parallel()
	const clients = 30 // more than breaker.minRequests
	var arrived, wg sync.WaitGroup
	arrived.Add(clients)
	r := newRig(t, func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/slow" {
			arrived.Done()
			<-q.Context().Done()
		}
	}, nil)
	ctx, hangUp := context.WithCancel(context.Background())
	defer hangUp()
	for range clients {
		wg.Go(func() {
			req, _ := http.NewRequestWithContext(ctx, "GET", r.url+"/slow", nil)
			req.Host = testHost
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
			}
		})
	}
	arrived.Wait() // every request is at the backend before the clients give up
	hangUp()
	wg.Wait()
	r.wantStatus(200, "GET", "/", "", "")
	closed := 0
	for _, e := range r.events() {
		if e.Action == actionClientClosed {
			closed++
		}
	}
	if closed != clients {
		t.Errorf("logged %d client_closed events, want %d", closed, clients)
	}
}

func TestFailingBackendTripsTheBreaker(t *testing.T) {
	t.Parallel()
	var hits atomic.Int64
	r := newRig(t, func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}, func(c *config.Config) { c.Breaker.MinRequests = 5 })
	for range 20 {
		r.send("GET", "/", "", "")
	}
	if n := hits.Load(); n != 5 {
		t.Errorf("a failing backend received %d requests, want 5 before the circuit opened", n)
	}
	r.wantStatus(502, "GET", "/", "", "")
}

// Otherwise one URL that crashes would be enough to take a site offline.
func TestApplicationErrorsDoNotTripTheBreaker(t *testing.T) {
	t.Parallel()
	r := newRig(t, func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/crash" {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}, func(c *config.Config) { c.Breaker.MinRequests = 5 })
	for range 60 {
		r.send("GET", "/crash", "", "")
	}
	r.wantStatus(200, "GET", "/", "", "")
}

func TestHungBackendTimesOut(t *testing.T) {
	t.Parallel()
	r := newRig(t, func(_ http.ResponseWriter, q *http.Request) { <-q.Context().Done() },
		func(c *config.Config) { c.Timeouts.UpstreamHeaderMs = 100 })
	r.wantStatus(502, "GET", "/", "", "")
}

func TestWebSocketUpgrade(t *testing.T) {
	t.Parallel()
	r := newRig(t, func(w http.ResponseWriter, _ *http.Request) {
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = rw.Flush()
		line, _ := rw.ReadString('\n')
		_, _ = io.WriteString(c, "echo "+line)
	}, func(c *config.Config) { c.WAF.InspectResponseBody = true })
	c := r.dial()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, "GET /ws HTTP/1.1\r\nHost: "+testHost+"\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("no upgrade: %v %v", resp, err)
	}
	_, _ = io.WriteString(c, "ping\n")
	if line, err := br.ReadString('\n'); line != "echo ping\n" {
		t.Fatalf("got %q %v, want an echo", line, err)
	}
	c.Close()
	if e := r.events(); len(e) != 1 || e[0].Status != 101 {
		t.Errorf("events = %+v, want one with status 101", e)
	}
}

func TestEventStreamIsNotHeldBack(t *testing.T) {
	t.Parallel()
	r := newRig(t, func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: first\n\n")
		_ = http.NewResponseController(w).Flush()
		<-q.Context().Done()
	}, func(c *config.Config) { c.WAF.InspectResponseBody = true })
	c := r.dial()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, strings.ReplaceAll("GET / HTTP/1.1\n"+rawHeaders+"\n", "\n", "\r\n"))
	var got strings.Builder
	buf := make([]byte, 1024)
	for !strings.Contains(got.String(), "data: first") {
		n, err := c.Read(buf)
		got.Write(buf[:n])
		if err != nil {
			t.Fatalf("the first event never arrived: %q, %v", got.String(), err)
		}
	}
}

func TestResponseInspection(t *testing.T) {
	t.Parallel()
	const leak = "<html>You have an error in your SQL syntax; check the manual that corresponds to your " +
		"MySQL server version for the right syntax to use near ''' at line 1</html>"
	page := func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		body := leak
		if q.URL.Path == "/fine" {
			body = "<html>" + strings.Repeat("All good. ", 200) + "</html>"
		}
		if !strings.Contains(q.Header.Get("Accept-Encoding"), "gzip") {
			_, _ = io.WriteString(w, body)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		_, _ = io.WriteString(gz, body)
		_ = gz.Close()
	}
	on := func(c *config.Config) { c.WAF.InspectResponseBody = true }
	r := newRig(t, page, on)
	for _, enc := range []string{"identity", "gzip", "gzip, br"} {
		status, body := r.send("GET", "/", "", "", "Accept-Encoding", enc)
		if status != 403 || strings.Contains(body, "SQL syntax") {
			t.Errorf("Accept-Encoding %s: got %d %.60q, want the error page blocked", enc, status, body)
		}
	}
	if status, body := r.send("GET", "/fine", "", ""); status != 200 || !strings.HasSuffix(body, "All good. </html>") {
		t.Errorf("clean page: got %d and %d bytes", status, len(body))
	}
	if s := r.metrics.Snapshot(); s.BlockedResp != 3 {
		t.Errorf("blockedResponse = %d, want 3", s.BlockedResp)
	}
}

func TestDetectModeLogsOnceWithTheRulesThatMatched(t *testing.T) {
	t.Parallel()
	r := newRig(t, okBackend, func(c *config.Config) {
		c.WAF.Mode = config.ModeDetect
		c.WAF.InspectResponseBody = true
	})
	r.wantStatus(200, "GET", sqliQuery+"&token=hunter2", "", "")
	r.wantStatus(200, "GET", "/", "", "")
	events := r.events()
	if len(events) != 2 {
		t.Fatalf("two requests logged %d events", len(events))
	}
	if clean := events[1]; clean.Action != actionAllow || len(clean.Rules) != 0 {
		t.Errorf("clean request logged as %s with rules %v", clean.Action, clean.Rules)
	}
	e := events[0]
	if e.Action != actionDetect || e.Status != 200 || e.Phase != "request" || e.Backend == "" || e.RequestID == "" {
		t.Errorf("unexpected event: %+v", e)
	}
	sqli := false
	for _, m := range e.Rules {
		sqli = sqli || m.ID/1000 == 942
		if isScoring := m.ID/1000 == 949; isScoring {
			t.Errorf("bookkeeping rule %d listed as a match", m.ID)
		}
	}
	if !sqli {
		t.Errorf("rules = %+v, want a 942xxx SQL injection rule", e.Rules)
	}
	if strings.Contains(e.Query, "hunter2") {
		t.Errorf("query %q was logged without redacting the token", e.Query)
	}
	if s := r.metrics.Snapshot(); s.WouldBlock != 1 || len(s.RecentVerdicts) != 2 {
		t.Errorf("wouldBlock=%d verdicts=%d, want 1 and 2", s.WouldBlock, len(s.RecentVerdicts))
	}
}

func TestBlockPageHidesTheRule(t *testing.T) {
	t.Parallel()
	r := newRig(t, okBackend, nil)
	_, body := r.send("GET", sqliQuery, "", "")
	e := r.events()[0]
	if !strings.Contains(body, e.RequestID) {
		t.Errorf("body %q does not carry the reference %s", body, e.RequestID)
	}
	if strings.Contains(body, fmt.Sprint(e.RuleID)) || strings.Contains(body, "rule") {
		t.Errorf("body %q tells the client which rule fired", body)
	}
}

func TestEngineFailure(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		failOpen bool
		mode     string
		want     int
	}{
		{"fails closed by default", false, config.ModeBlock, 500},
		{"fails open when asked to", true, config.ModeBlock, 200},
		{"never blocks in detect mode", false, config.ModeDetect, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, okBackend, func(c *config.Config) {
				c.WAF.FailOpen, c.WAF.Mode, c.WAF.AutoBypassOnPanics = tc.failOpen, tc.mode, 2
			})
			r.dp.SetEngine(new(waf.Engine))
			r.wantStatus(tc.want, "GET", "/", "", "")
			if r.dp.GetBypass() {
				t.Fatal("the bridge opened after one panic, want two")
			}
			r.wantStatus(tc.want, "GET", "/", "", "")
			if !r.dp.GetBypass() {
				t.Fatal("the bridge should open after two panics")
			}
			r.wantStatus(200, "GET", "/", "", "")
		})
	}
}

func TestForwardedHeaders(t *testing.T) {
	t.Parallel()
	backend := func(w http.ResponseWriter, q *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"for": strings.Join(q.Header.Values("X-Forwarded-For"), "|"), "proto": q.Header.Get("X-Forwarded-Proto"),
			"real": q.Header.Get("X-Real-Ip"), "host": q.Host, "id": q.Header.Get("X-Request-Id"),
		})
	}
	spoof := []string{"X-Forwarded-For", "6.6.6.6, 203.0.113.9", "X-Real-Ip", "6.6.6.6", "X-Forwarded-Proto", "https", "X-Request-Id", "spoofed"}

	ask := func(r *rig) map[string]string {
		_, body := r.send("GET", "/", "", "", spoof...)
		got := map[string]string{}
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatalf("%v in %q", err, body)
		}
		return got
	}

	direct := newRig(t, backend, nil)
	got := ask(direct)
	if got["for"] != "127.0.0.1" || got["real"] != "127.0.0.1" || got["proto"] != "http" || got["host"] != testHost || got["id"] == "spoofed" {
		t.Errorf("untrusted peer: backend saw %v", got)
	}
	if ip := direct.events()[0].ClientIP; ip != "127.0.0.1" {
		t.Errorf("untrusted peer: logged client %s", ip)
	}

	behind := newRig(t, backend, func(c *config.Config) { c.Listen.TrustedProxies = []string{"127.0.0.0/8"} })
	got = ask(behind)
	if got["for"] != "6.6.6.6, 203.0.113.9, 127.0.0.1" || got["real"] != "203.0.113.9" || got["proto"] != "https" {
		t.Errorf("trusted peer: backend saw %v", got)
	}
	if ip := behind.events()[0].ClientIP; ip != "203.0.113.9" {
		t.Errorf("trusted peer: logged client %s, want 203.0.113.9", ip)
	}
}

func TestBridgeAndUnknownHost(t *testing.T) {
	t.Parallel()
	r := newRig(t, okBackend, nil)
	r.dp.SetBypass(true)
	r.wantStatus(200, "GET", sqliQuery, "", "")
	r.dp.SetBypass(false)
	r.wantStatus(403, "GET", sqliQuery, "", "")

	if got := r.raw("GET / HTTP/1.1\nHost: other.example.com\nConnection: close\n\n"); !strings.Contains(got, "502") {
		t.Errorf("unknown host got %q, want 502", got)
	}
	if s := r.metrics.Snapshot(); s.NoRoute != 1 || s.Bypassed != 1 {
		t.Errorf("noRoute=%d bypassed=%d, want 1 and 1", s.NoRoute, s.Bypassed)
	}
}

func TestResponseAbortedByTheBackendIsLogged(t *testing.T) {
	t.Parallel()
	r := newRig(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = io.WriteString(w, "partial")
	}, nil)
	req, _ := http.NewRequest("GET", r.url, nil)
	req.Host = testHost
	if resp, err := http.DefaultClient.Do(req); err == nil {
		if _, err := io.ReadAll(resp.Body); err == nil {
			t.Error("the client should see the truncation")
		}
		resp.Body.Close()
	}
	if e := r.events(); len(e) != 1 || e[0].Action != actionUpstreamError {
		t.Errorf("events = %+v, want one upstream_error", e)
	}
}

func TestShippedRules(t *testing.T) {
	t.Parallel()
	r := newRig(t, okBackend, func(c *config.Config) {
		c.WAF.CustomRulesPath = "../../rules/custom.conf"
		c.WAF.ExclusionsPath = "../../rules/exclusions.conf"
	})
	for _, p := range []string{"/internal-admin", "//internal-admin", "/x/../internal-admin", "/internal%2dadmin", "/INTERNAL-ADMIN/users"} {
		if got := r.raw("GET " + p + " HTTP/1.1\n" + rawHeaders + "\n"); !strings.Contains(got, "403") {
			t.Errorf("%s: %q, want 403", p, got)
		}
	}
	if got := r.raw("GET / HTTP/1.1\nHost: " + testHost + "\nAccept: */*\nConnection: close\n\n"); !strings.Contains(got, "403") {
		t.Errorf("no User-Agent: %q, want 403", got)
	}
	r.wantStatus(200, "GET", "/", "", "")
}

// The path after a double slash must not be read as a hostname and skipped.
func TestDoubleSlashPathIsInspected(t *testing.T) {
	t.Parallel()
	r := newRig(t, okBackend, nil)
	if got := r.raw("GET //..%2f..%2f..%2fetc%2fpasswd/x HTTP/1.1\n" + rawHeaders + "\n"); !strings.Contains(got, "403") {
		t.Errorf("got %q, want 403", got)
	}
}

func TestRedirectToHTTPS(t *testing.T) {
	t.Parallel()
	r := newRig(t, okBackend, nil)
	for host, want := range map[string]string{
		testHost + ":8080": "https://" + testHost + "/a?b=c",
		"evil.example":     "",
	} {
		req := httptest.NewRequest("GET", "http://x/a?b=c", nil)
		req.Host = host
		w := httptest.NewRecorder()
		r.dp.RedirectToHTTPS(w, req)
		if got := w.Header().Get("Location"); got != want {
			t.Errorf("%s redirected to %q, want %q", host, got, want)
		}
	}
}

func BenchmarkProxyGET(b *testing.B) {
	for _, mode := range []string{config.ModeOff, config.ModeBlock} {
		b.Run("waf="+mode, func(b *testing.B) {
			r := newRig(b, okBackend, func(c *config.Config) { c.WAF.Mode = mode })
			b.ReportAllocs()
			for b.Loop() {
				req := httptest.NewRequest("GET", "http://"+testHost+"/products?category=books&page=2", http.NoBody)
				req.Header.Set("User-Agent", "Mozilla/5.0")
				req.Header.Set("Accept", "*/*")
				w := httptest.NewRecorder()
				r.dp.ServeHTTP(w, req)
				if w.Code != 200 {
					b.Fatalf("status %d", w.Code)
				}
			}
		})
	}
}

// A backend that is down should cost no visitor anything while another is up.
func TestFailover(t *testing.T) {
	t.Parallel()
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead.Close() // refuses connections from now on
	r := newRig(t, func(w http.ResponseWriter, q *http.Request) {
		b, _ := io.ReadAll(q.Body)
		fmt.Fprintf(w, "%s %s %s host=%s", q.Method, q.URL, b, q.Host)
	}, func(c *config.Config) {
		c.Upstreams[0].Targets = []string{"http://" + dead.Addr().String() + "/base", c.Upstreams[0].Target + "/base"}
	})
	for range 30 {
		if s, body := r.send("GET", "/a%2Fb?x=1", "", ""); s != 200 || body != "GET /base/a%2Fb?x=1  host="+testHost {
			t.Fatalf("GET: %d %q", s, body)
		}
		if s, body := r.send("POST", "/c", form, "k=v"); s != 200 || body != "POST /base/c k=v host="+testHost {
			t.Fatalf("POST: %d %q", s, body)
		}
	}
	for _, e := range r.events() {
		if strings.Contains(e.Backend, dead.Addr().String()) {
			t.Fatalf("logged the backend that did not answer: %+v", e)
		}
	}
	if s := r.breaker.State("http://" + dead.Addr().String()); s != "open" {
		t.Errorf("circuit of the dead backend is %s, want open", s)
	}
}

func TestFailoverEndsWhenNothingIsLeft(t *testing.T) {
	t.Parallel()
	r := newRig(t, okBackend, func(c *config.Config) {
		c.Upstreams[0].Targets = []string{"http://127.0.0.1:1", "http://127.0.0.1:2"}
	})
	r.wantStatus(502, "POST", "/", form, "k=v")
}

func TestFullBodyBufferShedsInEveryMode(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{config.ModeBlock, config.ModeDetect} {
		arrived, release := make(chan struct{}), make(chan struct{})
		r := newRig(t, func(_ http.ResponseWriter, q *http.Request) {
			if q.URL.Path == "/hold" {
				close(arrived)
				<-release
			}
		}, func(c *config.Config) {
			c.WAF.Mode, c.WAF.MaxBodyBytes, c.WAF.MaxBufferBytes = mode, 4096, 4096
		})
		// A body stays in memory until its request is over, so once this one has
		// reached the backend the buffer is full.
		var wg sync.WaitGroup
		wg.Go(func() { r.wantStatus(200, "POST", "/hold", form, "k="+strings.Repeat("v", 3900)) })
		<-arrived
		r.wantStatus(503, "POST", "/", form, "k="+strings.Repeat("v", 1000))
		r.wantStatus(200, "GET", "/", "", "")
		close(release)
		wg.Wait()
		waitFor(t, "the buffer to be released", func() bool { return r.active.Load() == 0 })
		r.wantStatus(200, "POST", "/", form, "k="+strings.Repeat("v", 1000))
	}
}
