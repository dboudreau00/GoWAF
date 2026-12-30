// Package proxy is the data plane. For every request it resolves the upstream by
// Host, applies admission control, runs request-phase WAF rules, picks a healthy
// backend, proxies, runs response-phase rules on the way back, feeds the circuit
// breaker, and logs one decision.
package proxy

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dboudreau00/GoWAF/internal/admission"
	"github.com/dboudreau00/GoWAF/internal/breaker"
	"github.com/dboudreau00/GoWAF/internal/config"
	"github.com/dboudreau00/GoWAF/internal/logstore"
	"github.com/dboudreau00/GoWAF/internal/metrics"
	"github.com/dboudreau00/GoWAF/internal/waf"
)

// Decision actions, as they appear in the log.
const (
	actionAllow         = "allow"
	actionBlock         = "block"
	actionDetect        = "detect"
	actionQueueRejected = "queue_rejected"
	actionNoRoute       = "no_route"
	actionUpstreamError = "upstream_error"
	actionWAFError      = "waf_error"
	actionClientClosed  = "client_closed"
)

// statusClientClosed is the conventional log status for a client that hung up
// before it was answered. It is never sent.
const statusClientClosed = 499

var (
	errResponseBlocked = errors.New("response blocked by WAF")
	errNotInspected    = errors.New("response could not be inspected")
)

// DataPlane is the top-level http.Handler for proxied traffic.
type DataPlane struct {
	cfg     *config.Manager
	metrics *metrics.Metrics
	admit   *admission.Controller
	breaker *breaker.Group
	logger  *logstore.Logger
	proxy   *httputil.ReverseProxy

	engine atomic.Pointer[waf.Engine] // swapped when rule-affecting config changes
	bypass atomic.Bool                // global bridge switch (operational, not persisted)
	rt     atomic.Pointer[runtimeState]
}

// runtimeState is everything compiled from the config. A request loads it once
// and keeps it, so a reload never changes the rules under a request in flight.
type runtimeState struct {
	hosts           map[string]*upstream
	trusted         []netip.Prefix
	inspectResp     bool
	inspectRespBody bool
	failOpen        bool
	readBodyTimeout time.Duration
	redact          []string
}

type upstream struct {
	mode    string // effective WAF mode (block|detect|off)
	bypass  bool   // per-upstream bridge
	targets []*backendTarget
	rr      atomic.Uint32
}

type backendTarget struct {
	raw string
	url *url.URL
}

func backendKey(u *url.URL) string { return u.Scheme + "://" + u.Host }

// pick selects the next healthy backend (round-robin), consulting the breaker.
// It returns false when every circuit is open and none is ready to probe.
// Backends in tried are passed over.
func (up *upstream) pick(g *breaker.Group, tried ...*backendTarget) (*backendTarget, bool) {
	n := uint32(len(up.targets))
	start := up.rr.Add(1) % n
	for i := range n {
		t := up.targets[(start+i)%n]
		if !slices.Contains(tried, t) && g.Allow(backendKey(t.url)) {
			return t, true
		}
	}
	return nil, false
}

func NewDataPlane(mgr *config.Manager, m *metrics.Metrics, admit *admission.Controller,
	br *breaker.Group, engine *waf.Engine, logger *logstore.Logger) (*DataPlane, error) {
	const maxIdlePerBackend = 256 // the default of 2 would redial constantly under load
	base := &http.Transport{
		// No Proxy: backend traffic must not follow HTTP_PROXY from the environment.
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4 * maxIdlePerBackend,
		MaxIdleConnsPerHost:   maxIdlePerBackend,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: ms(mgr.Get().Timeouts.UpstreamHeaderMs),
		ExpectContinueTimeout: time.Second,
	}
	dp := &DataPlane{cfg: mgr, metrics: m, admit: admit, breaker: br, logger: logger}
	dp.proxy = &httputil.ReverseProxy{
		Rewrite:        rewrite,
		ModifyResponse: dp.inspectResponse,
		ErrorHandler:   dp.handleProxyError,
		Transport:      &breakerTransport{base: base, br: br},
		BufferPool:     &bufferPool{},
	}
	dp.engine.Store(engine)
	if err := dp.Rebuild(); err != nil {
		return nil, err
	}
	return dp, nil
}

// SetEngine swaps in a newly built rule engine. Requests in flight keep the
// engine they started with.
func (dp *DataPlane) SetEngine(e *waf.Engine) { dp.engine.Store(e) }

// Rebuild recompiles routing from the current config.
func (dp *DataPlane) Rebuild() error {
	cfg := dp.cfg.Get()
	trusted, err := cfg.Listen.TrustedPrefixes()
	if err != nil {
		return err
	}
	rt := &runtimeState{
		hosts:           make(map[string]*upstream, len(cfg.Upstreams)),
		trusted:         trusted,
		inspectResp:     cfg.WAF.InspectResponse,
		inspectRespBody: cfg.WAF.InspectResponseBody,
		failOpen:        cfg.WAF.FailOpen,
		readBodyTimeout: ms(cfg.Timeouts.ReadBodyMs),
		redact:          cfg.Logging.RedactParams,
	}
	keys := map[string]bool{}
	for _, uc := range cfg.Upstreams {
		up := &upstream{mode: cfg.EffectiveMode(uc), bypass: uc.Bypass}
		for _, raw := range uc.Backends() {
			u, err := url.Parse(raw)
			if err != nil {
				return fmt.Errorf("proxy: upstream %q target %q: %w", uc.Host, raw, err)
			}
			up.targets = append(up.targets, &backendTarget{raw: raw, url: u})
			keys[backendKey(u)] = true
		}
		rt.hosts[normalizeHost(uc.Host)] = up
	}
	dp.rt.Store(rt)
	dp.breaker.Retain(keys)
	return nil
}

// exchange is the state of one request, shared with the ReverseProxy callbacks.
type exchange struct {
	id       string
	start    time.Time
	clientIP string
	trusted  bool // the direct peer is a trusted proxy
	rt       *runtimeState
	mode     string
	tx       *waf.Tx
	up       *upstream
	target   *backendTarget
	route    url.URL // the outgoing URL before a backend was put into it
	body     *clientBody
	rec      *statusRecorder

	action string
	status int // answered by the proxy itself; 0 means use rec
	result *waf.Result
	err    error
}

type ctxKey struct{}

func exchangeFrom(ctx context.Context) *exchange {
	x, _ := ctx.Value(ctxKey{}).(*exchange)
	return x
}

func (dp *DataPlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rt := dp.rt.Load()
	x := &exchange{id: rand.Text(), start: time.Now(), rt: rt, rec: &statusRecorder{ResponseWriter: w}}
	x.clientIP, x.trusted = clientIP(r, rt.trusted)
	dp.metrics.IncTotal()
	if r.ContentLength > 0 {
		dp.metrics.AddBytesIn(r.ContentLength)
	}
	// Deferred so that a response aborted halfway, which ReverseProxy signals
	// with a panic, still leaves a record.
	defer dp.finish(x, r)

	up := rt.hosts[normalizeHost(r.Host)]
	if up == nil {
		x.refuse(actionNoRoute, http.StatusBadGateway, "No upstream configured for this host.")
		return
	}
	x.up, x.mode = up, up.mode

	release, ok := dp.admit.Acquire(r.Context())
	if !ok {
		if r.Context().Err() != nil {
			x.clientClosed()
			return
		}
		x.shed()
		return
	}
	defer release()

	bridged := dp.bypass.Load() || up.bypass
	if bridged {
		dp.metrics.IncBypassed()
	}
	if !bridged && up.mode != config.ModeOff {
		x.tx = dp.engine.Load().NewTx() // closed by finish
		if !dp.inspectRequest(x, r) {
			return
		}
	}

	target, ok := up.pick(dp.breaker)
	if !ok {
		x.err = errors.New("every backend circuit is open")
		x.rec.Header().Set("Retry-After", "5")
		x.refuse(actionUpstreamError, http.StatusBadGateway, "Upstream unavailable.")
		return
	}
	x.target = target

	if r.Body != nil && r.Body != http.NoBody {
		x.body = &clientBody{ReadCloser: r.Body}
		r.Body = x.body
	}
	dp.proxy.ServeHTTP(x.rec, r.WithContext(context.WithValue(r.Context(), ctxKey{}, x)))

	if x.action == "" {
		x.action = actionAllow
		if x.rec.status >= http.StatusInternalServerError {
			x.action = actionUpstreamError
		}
	}
}

// inspectRequest runs the request phase and reports whether to go on. When it
// returns false the client has been answered.
func (dp *DataPlane) inspectRequest(x *exchange, r *http.Request) bool {
	hasBody := r.Body != nil && r.Body != http.NoBody
	ctl := http.NewResponseController(x.rec)
	if hasBody {
		// The slot is already held here, so a stalled upload has to end.
		_ = ctl.SetReadDeadline(time.Now().Add(x.rt.readBodyTimeout))
	}
	proceed := func() bool {
		if hasBody {
			_ = ctl.SetReadDeadline(time.Time{})
		}
		return true
	}
	res, err := x.tx.EvaluateRequest(r, x.clientIP)

	switch {
	case errors.Is(err, waf.ErrBodyRead):
		return dp.refuseUnreadable(x, r, err)
	case errors.Is(err, waf.ErrBodyTooLarge):
		res = waf.Result{Interrupted: true, Phase: "request",
			Status: http.StatusRequestEntityTooLarge, Msg: err.Error()}
	case errors.Is(err, waf.ErrBufferFull):
		x.err = err
		x.rec.Header().Set("Connection", "close")
		x.shed()
		return false
	case errors.Is(err, waf.ErrBusy):
		x.err = err
		if r.Context().Err() != nil {
			x.clientClosed()
			return false
		}
		if x.mode != config.ModeDetect {
			x.shed()
			return false
		}
		return proceed()
	case err != nil:
		if dp.tolerate(x, err) {
			// Half an evaluation is no basis for judging the response.
			x.tx.Close()
			x.tx = nil
			return proceed()
		}
		x.err = err
		x.refuse(actionWAFError, http.StatusInternalServerError, "Request could not be inspected.")
		return false
	}
	if !res.Interrupted {
		return proceed()
	}
	x.result = &res
	if x.mode == config.ModeDetect {
		x.action = actionDetect
		return proceed()
	}
	x.block()
	return false
}

// refuseUnreadable answers a request whose body broke off or was malformed.
// This applies in detect mode too: there is no complete request to forward.
func (dp *DataPlane) refuseUnreadable(x *exchange, r *http.Request, err error) bool {
	status := http.StatusBadRequest
	// Checked first, because net/http cancels the context on a timeout as well.
	if errors.Is(err, os.ErrDeadlineExceeded) {
		status = http.StatusRequestTimeout
	} else if r.Context().Err() != nil {
		x.clientClosed()
		return false
	}
	x.result = &waf.Result{Interrupted: true, Phase: "request", Status: status, Msg: err.Error()}
	x.rec.Header().Set("Connection", "close")
	x.block()
	return false
}

// tolerate counts an engine failure and reports whether traffic should pass
// uninspected because of it.
func (dp *DataPlane) tolerate(x *exchange, err error) bool {
	dp.metrics.IncWAFError()
	if errors.Is(err, waf.ErrPanic) {
		dp.metrics.IncWAFPanic()
		dp.maybeAutoBypass()
	}
	log.Printf("proxy: request %s: %v", x.id, err)
	return x.rt.failOpen || x.mode == config.ModeDetect
}

func rewrite(pr *httputil.ProxyRequest) {
	x := exchangeFrom(pr.In.Context())
	x.route = *pr.Out.URL
	pr.SetURL(x.target.url)
	pr.Out.Host = pr.In.Host // backends route on the public name

	// ReverseProxy has already removed the client's forwarding headers. They are
	// only put back when they come from a trusted proxy.
	if x.trusted {
		pr.Out.Header["X-Forwarded-For"] = pr.In.Header["X-Forwarded-For"]
	}
	pr.SetXForwarded()
	if proto := pr.In.Header.Get("X-Forwarded-Proto"); x.trusted && (proto == "http" || proto == "https") {
		pr.Out.Header.Set("X-Forwarded-Proto", proto)
	}
	pr.Out.Header.Set("X-Real-Ip", x.clientIP)
	pr.Out.Header.Set("X-Request-Id", x.id)

	if x.tx != nil && x.rt.inspectRespBody {
		// Compressed replies cannot be inspected. Without this header the
		// transport negotiates gzip itself and hands over plain text.
		pr.Out.Header.Del("Accept-Encoding")
	}
}

func (dp *DataPlane) inspectResponse(resp *http.Response) error {
	x := exchangeFrom(resp.Request.Context())
	if resp.StatusCode == http.StatusSwitchingProtocols {
		x.rec.status = resp.StatusCode // the hijacked connection bypasses WriteHeader
	}
	if x.tx == nil || !x.rt.inspectResp || x.result != nil {
		return nil
	}
	res, err := x.tx.EvaluateResponse(resp)
	switch {
	case errors.Is(err, waf.ErrBodyRead):
		return err
	case err != nil:
		if dp.tolerate(x, err) {
			return nil
		}
		return fmt.Errorf("%w: %w", errNotInspected, err)
	case !res.Interrupted:
		return nil
	}
	x.result = &res
	if x.mode == config.ModeDetect {
		x.action = actionDetect
		return nil
	}
	return errResponseBlocked
}

func (dp *DataPlane) handleProxyError(_ http.ResponseWriter, r *http.Request, err error) {
	x := exchangeFrom(r.Context())
	switch {
	case errors.Is(err, errResponseBlocked):
		x.block()
	case errors.Is(err, errNotInspected):
		x.err = err
		x.refuse(actionWAFError, http.StatusInternalServerError, "Response could not be inspected.")
	case x.clientFailed(r.Context()):
		x.err = err
		x.clientClosed()
	default:
		x.err = err
		x.rec.Header().Set("Retry-After", "5")
		x.refuse(actionUpstreamError, http.StatusBadGateway, "Upstream unavailable.")
	}
}

// refuse answers the client directly.
func (x *exchange) refuse(action string, status int, text string) {
	x.action, x.status = action, status
	h := x.rec.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	x.rec.WriteHeader(status)
	fmt.Fprintf(x.rec, "%s\nReference: %s\n", text, x.id)
}

func (x *exchange) shed() {
	x.rec.Header().Set("Retry-After", "2")
	x.refuse(actionQueueRejected, http.StatusServiceUnavailable, "Server busy, try again shortly.")
}

// block refuses with the verdict in x.result. The rule stays out of the reply,
// where it would tell an attacker what to work around; the reference finds it in
// the log.
func (x *exchange) block() {
	if x.result.Location != "" {
		x.rec.Header().Set("Location", x.result.Location)
	}
	text := "Request blocked."
	if x.result.Status == http.StatusRequestEntityTooLarge {
		text = "Request body too large."
	}
	x.refuse(actionBlock, x.result.Status, text)
}

func (x *exchange) clientClosed() {
	x.action, x.status = actionClientClosed, statusClientClosed
	// Usually nobody is left to read this. It covers a client that stopped
	// sending but still listens.
	x.rec.WriteHeader(http.StatusBadRequest)
}

func (x *exchange) clientFailed(ctx context.Context) bool {
	return ctx.Err() != nil || (x.body != nil && x.body.failed.Load())
}

// finish counts and logs the outcome, exactly once per request.
func (dp *DataPlane) finish(x *exchange, r *http.Request) {
	defer x.tx.Close()
	if x.action == "" { // the response was aborted halfway
		x.action = actionUpstreamError
		if x.clientFailed(r.Context()) {
			x.action = actionClientClosed
		}
	}
	dp.metrics.AddBytesOut(x.rec.bytes)
	switch x.action {
	case actionAllow:
		dp.metrics.RecordVerdict(metrics.VerdictAllow)
	case actionDetect:
		dp.metrics.IncWouldBlock()
		dp.metrics.RecordVerdict(metrics.VerdictDetect)
	case actionBlock:
		dp.metrics.IncBlocked()
		if x.result.Phase == "response" {
			dp.metrics.IncBlockedResp()
		}
		dp.metrics.RecordVerdict(metrics.VerdictBlock)
	case actionQueueRejected:
		dp.metrics.IncQueueRejected()
		dp.metrics.RecordVerdict(metrics.VerdictShed)
	case actionNoRoute:
		dp.metrics.IncNoRoute()
		dp.metrics.RecordVerdict(metrics.VerdictError)
	case actionUpstreamError:
		dp.metrics.IncUpstreamErr()
		dp.metrics.RecordVerdict(metrics.VerdictError)
	case actionWAFError:
		dp.metrics.RecordVerdict(metrics.VerdictError)
	}

	e := logstore.Event{
		Time:      x.start.UTC(),
		RequestID: x.id,
		ClientIP:  x.clientIP,
		Host:      r.Host,
		Method:    r.Method,
		Path:      r.URL.Path,
		Query:     logstore.RedactQuery(r.URL.RawQuery, x.rt.redact),
		UserAgent: r.UserAgent(),
		Action:    x.action,
		Rules:     x.tx.Matches(),
		Status:    x.status,
		LatencyMs: float64(time.Since(x.start).Microseconds()) / 1000,
		BytesIn:   max(r.ContentLength, 0),
		BytesOut:  x.rec.bytes,
		WAFMode:   x.mode,
	}
	if e.Status == 0 {
		e.Status = x.rec.status
	}
	if x.result != nil {
		e.Phase, e.RuleID, e.RuleMsg = x.result.Phase, x.result.RuleID, x.result.Msg
	}
	if x.target != nil {
		e.Backend = x.target.raw
	}
	if x.err != nil {
		e.Error = x.err.Error()
	}
	dp.logger.Log(e)
}

// RedirectToHTTPS answers plaintext requests for a configured host with a
// redirect. Other hosts are refused, so the Host header cannot steer it.
func (dp *DataPlane) RedirectToHTTPS(w http.ResponseWriter, r *http.Request) {
	host := normalizeHost(r.Host)
	if dp.rt.Load().hosts[host] == nil {
		http.Error(w, "No upstream configured for this host.", http.StatusBadGateway)
		return
	}
	w.Header().Set("Location", "https://"+host+r.URL.RequestURI())
	w.WriteHeader(http.StatusPermanentRedirect)
}

// maybeAutoBypass opens the global bridge once WAF panics reach the configured
// threshold.
func (dp *DataPlane) maybeAutoBypass() {
	n := dp.cfg.Get().WAF.AutoBypassOnPanics
	if n > 0 && dp.metrics.WAFPanics() >= int64(n) && dp.bypass.CompareAndSwap(false, true) {
		log.Printf("proxy: bridge opened automatically after %d WAF panics", dp.metrics.WAFPanics())
	}
}

// SetBypass and GetBypass implement the bridge control used by the panel.
func (dp *DataPlane) SetBypass(on bool) { dp.bypass.Store(on) }
func (dp *DataPlane) GetBypass() bool   { return dp.bypass.Load() }

// breakerTransport records each upstream outcome into the circuit breaker.
type breakerTransport struct {
	base http.RoundTripper
	br   *breaker.Group
}

func (t *breakerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	x := exchangeFrom(req.Context())
	resp, err := t.send(x, req)
	// A backend that cannot be connected to has received nothing, so any request
	// can go to another one, as long as its body can be sent from the start.
	for tried := []*backendTarget{x.target}; isDialError(err) && !x.clientFailed(req.Context()); tried = append(tried, x.target) {
		if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
			break
		}
		next, ok := x.up.pick(t.br, tried...)
		if !ok {
			break
		}
		again, cerr := x.retarget(req, next)
		if cerr != nil {
			t.br.Abandon(backendKey(next.url))
			break
		}
		x.target = next
		resp, err = t.send(x, again)
	}
	return resp, err
}

// retarget copies an outgoing request and points it at another backend.
func (x *exchange) retarget(req *http.Request, to *backendTarget) (*http.Request, error) {
	out := req.Clone(req.Context())
	u := x.route
	out.URL = &u
	(&httputil.ProxyRequest{Out: out}).SetURL(to.url)
	out.Host = req.Host // SetURL clears it
	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, err
		}
		out.Body = body
	}
	return out, nil
}

func isDialError(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

// send makes one attempt and records its outcome.
func (t *breakerTransport) send(x *exchange, req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	key := backendKey(req.URL)
	if err != nil && x.clientFailed(req.Context()) {
		t.br.Abandon(key)
		return resp, err
	}
	t.br.Record(key, err == nil && !unavailable(resp.StatusCode))
	return resp, err
}

// unavailable reports whether a status means the backend cannot serve anyone. A
// plain 500 does not: it is about one request, and counting it would let anybody
// who finds a URL that crashes take the whole site offline by repeating it.
func unavailable(status int) bool {
	switch status {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// clientBody remembers whether reading from the client failed, which the
// transport would otherwise report as if the backend had.
type clientBody struct {
	io.ReadCloser
	failed atomic.Bool
}

func (b *clientBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		b.failed.Store(true)
	}
	return n, err
}

// statusRecorder captures the response status and byte count. Unwrap is what
// keeps flushing and connection upgrades working through it.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (s *statusRecorder) WriteHeader(code int) {
	// Informational responses can precede the real one.
	if s.status == 0 && code >= http.StatusOK {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.WriteHeader(http.StatusOK)
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += int64(n)
	return n, err
}

type bufferPool struct{ p sync.Pool }

func (b *bufferPool) Get() []byte {
	if v, ok := b.p.Get().(*[]byte); ok {
		return *v
	}
	return make([]byte, 32<<10)
}

func (b *bufferPool) Put(buf []byte) { b.p.Put(&buf) }

// clientIP returns the address of the client and whether the direct peer is a
// trusted proxy. X-Forwarded-For is walked from the right, the end that trusted
// proxies append to, so entries a client made up are never reached.
func clientIP(r *http.Request, trusted []netip.Prefix) (ip string, viaTrusted bool) {
	peer, ok := parseIP(r.RemoteAddr)
	if !ok {
		return r.RemoteAddr, false
	}
	if !containsIP(trusted, peer) {
		return peer.String(), false
	}
	client := peer
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop, ok := parseIP(strings.TrimSpace(hops[i]))
		if !ok {
			break
		}
		client = hop
		if !containsIP(trusted, hop) {
			break
		}
	}
	return client.String(), true
}

func parseIP(s string) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	a, err := netip.ParseAddr(s)
	return a.Unmap(), err == nil
}

func containsIP(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// normalizeHost reduces a Host header to the form routes are keyed by.
func normalizeHost(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func ms(n int) time.Duration { return time.Duration(n) * time.Millisecond }
