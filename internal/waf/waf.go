// Package waf wraps the Coraza engine loaded with the OWASP Core Rule Set.
//
// The engine is built once and reused. Each request opens a transaction (Tx)
// that spans the whole exchange, because response-phase rules score against
// request-phase state.
package waf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"

	"github.com/dboudreau00/GoWAF/internal/config"
)

var (
	// ErrPanic indicates rule evaluation panicked.
	ErrPanic = errors.New("waf: evaluation panicked")
	// ErrBodyRead indicates a body could not be read in full, so it was neither
	// inspected nor fit to forward.
	ErrBodyRead = errors.New("waf: body could not be read")
	// ErrBodyTooLarge indicates the body exceeds the limit. The request body is
	// left complete, so a caller that only detects can still forward it.
	ErrBodyTooLarge = errors.New("waf: request body exceeds waf.maxBodyBytes or waf.maxTextBytes")
	// ErrBusy indicates too many large bodies are waiting for inspection.
	ErrBusy = errors.New("waf: too many large request bodies at once")
	// ErrBufferFull indicates waf.maxBufferBytes is used up. Part of the body has
	// been read, so the request cannot be forwarded.
	ErrBufferFull = errors.New("waf: no buffer space left for request bodies")
)

// contentTypes is the CRS default plus the JSON formats that APIs commonly use.
// Coraza parses every application/*+json body as JSON, so they are inspected.
var contentTypes = []string{
	"application/x-www-form-urlencoded", "multipart/form-data", "text/xml", "application/xml",
	"application/soap+xml", "application/json", "application/vnd.api+json", "application/json-patch+json",
	"application/merge-patch+json", "application/problem+json", "application/ld+json",
	"application/cloudevents+json", "application/scim+json", "application/reports+json",
}

// The rules cost several microseconds of CPU per byte of text, so a handful of
// large bodies could occupy every core. Bodies above heavyBody share a lane that
// is limited to half of them, which leaves the rest for ordinary requests.
const (
	heavyBody     = 8 << 10
	heavyLaneWait = 2 * time.Second
)

type Engine struct {
	waf             coraza.WAF
	inspectReqBody  bool
	maxReqBody      int64
	maxReqText      int64
	rejectOversized bool
	inspectRespBody bool
	maxRespBody     int64
	heavyLane       chan struct{}
	maxBuffered     int64
	buffered        atomic.Int64 // request body bytes held by open transactions
}

// Match is one rule that fired.
type Match struct {
	ID  int    `json:"id"`
	Msg string `json:"msg"`
}

// Result summarizes a WAF decision.
type Result struct {
	Interrupted bool
	Phase       string // "request" or "response"
	RuleID      int
	Status      int // status suggested by the interruption (typically 403)
	Msg         string
	Location    string // target of a redirect action
}

// New builds the WAF engine from configuration.
func New(cfg config.WAFConfig) (*Engine, error) {
	directives, err := buildDirectives(cfg)
	if err != nil {
		return nil, err
	}
	w, err := coraza.NewWAF(
		coraza.NewWAFConfig().
			WithRootFS(coreruleset.FS).
			WithDirectives(directives),
	)
	if err != nil {
		return nil, fmt.Errorf("waf: build engine: %w", err)
	}
	return &Engine{
		waf:             w,
		inspectReqBody:  cfg.InspectBody,
		maxReqBody:      cfg.MaxBodyBytes,
		maxReqText:      min(cfg.MaxTextBytes, cfg.MaxBodyBytes),
		rejectOversized: cfg.BodyLimitAction != config.BodyLimitPartial,
		inspectRespBody: cfg.InspectResponseBody,
		maxRespBody:     cfg.MaxResponseBodyBytes,
		maxBuffered:     cfg.MaxBufferBytes,
		heavyLane:       make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/2)),
	}, nil
}

// buildDirectives assembles the full SecLang program. The order matters: CRS
// settings and exclusions have to load before the rules they affect.
func buildDirectives(cfg config.WAFConfig) (string, error) {
	var b strings.Builder
	b.WriteString("Include @coraza.conf-recommended\n")
	b.WriteString("Include @crs-setup.conf.example\n")
	// Always enforcing here; the data plane decides block or detect per request.
	b.WriteString("SecRuleEngine On\n")
	// Coraza's audit log would copy cookies and credentials to disk. The decision
	// log replaces it.
	b.WriteString("SecAuditEngine Off\n")

	if cfg.InspectBody {
		// One above our own limit, so the data plane is what decides on oversize.
		// The in-memory limit matches, which keeps bodies off the disk.
		b.WriteString("SecRequestBodyAccess On\n")
		fmt.Fprintf(&b, "SecRequestBodyLimit %d\n", cfg.MaxBodyBytes+1)
		fmt.Fprintf(&b, "SecRequestBodyInMemoryLimit %d\n", cfg.MaxBodyBytes+1)
		// Covers text fields next to the files in a multipart body. Coraza parses
		// SecRequestBodyNoFilesLimit but does not act on it.
		fmt.Fprintf(&b, "SecRule ARGS_COMBINED_SIZE \"@gt %d\" \"id:99001,phase:2,t:none,deny,status:413,log,"+
			"msg:'Request text exceeds waf.maxTextBytes'\"\n", cfg.MaxTextBytes)
	} else {
		b.WriteString("SecRequestBodyAccess Off\n")
	}

	if cfg.InspectResponseBody {
		b.WriteString("SecResponseBodyAccess On\n")
		fmt.Fprintf(&b, "SecResponseBodyLimit %d\n", cfg.MaxResponseBodyBytes+1)
		b.WriteString("SecResponseBodyLimitAction ProcessPartial\n")
		b.WriteString("SecResponseBodyMimeType text/plain text/html text/xml application/json\n")
	} else {
		b.WriteString("SecResponseBodyAccess Off\n")
	}

	setvar := func(id int, format string, args ...any) {
		fmt.Fprintf(&b, "SecAction \"id:%d,phase:1,nolog,pass,t:none,setvar:'tx.%s'\"\n", id, fmt.Sprintf(format, args...))
	}
	setvar(900000, "blocking_paranoia_level=%d", cfg.ParanoiaLevel)
	setvar(900001, "detection_paranoia_level=%d", cfg.ParanoiaLevel)
	// Parse bodies that arrive without a Content-Type instead of skipping them.
	setvar(900010, "enforce_bodyproc_urlencoded=1")
	setvar(900110, "inbound_anomaly_score_threshold=%d", cfg.AnomalyThreshold)
	if cfg.OutboundAnomalyThreshold > 0 {
		setvar(900111, "outbound_anomaly_score_threshold=%d", cfg.OutboundAnomalyThreshold)
	}
	if len(cfg.AllowedMethods) > 0 {
		setvar(900200, "allowed_methods=%s", strings.Join(cfg.AllowedMethods, " "))
	}

	setvar(900220, "allowed_request_content_type=|%s|",
		strings.Join(append(slices.Clone(contentTypes), cfg.AllowedContentTypes...), "| |"))

	// Host files are inlined: an Include would resolve inside the embedded CRS.
	if err := inline(&b, "exclusions", cfg.ExclusionsPath); err != nil {
		return "", err
	}
	b.WriteString("Include @owasp_crs/*.conf\n")
	if err := inline(&b, "custom rules", cfg.CustomRulesPath); err != nil {
		return "", err
	}
	return b.String(), nil
}

// Tx is a single request/response transaction. Create one per exchange with
// NewTx and always Close it.
type Tx struct {
	tx   types.Transaction // nil until EvaluateRequest
	eng  *Engine
	held int64 // body bytes counted in eng.buffered
}

func (e *Engine) NewTx() *Tx { return &Tx{eng: e} }

// Close releases the transaction.
func (t *Tx) Close() {
	if t == nil {
		return
	}
	t.eng.buffered.Add(-t.held)
	t.held = 0
	if t.tx == nil {
		return
	}
	defer func() { _ = recover() }() // teardown must never take down a request
	t.tx.ProcessLogging()
	_ = t.tx.Close()
	t.tx = nil
}

// EvaluateRequest runs request-phase inspection. It leaves r.Body holding the
// complete original body, except after ErrBodyRead.
func (t *Tx) EvaluateRequest(r *http.Request, clientIP string) (res Result, err error) {
	defer recoverTo(&res, &err)
	tx := t.eng.waf.NewTransaction()
	t.tx = tx

	tx.ProcessConnection(clientIP, 0, "", 0)
	tx.ProcessURI(r.URL.String(), r.Method, r.Proto)

	for k, vals := range r.Header {
		for _, v := range vals {
			tx.AddRequestHeader(k, v)
		}
	}
	// net/http moves these two out of the header map.
	if r.Host != "" {
		tx.AddRequestHeader("Host", r.Host)
		tx.SetServerName(r.Host)
	}
	for _, te := range r.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", te)
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		return t.interruption(it, "request"), nil
	}

	if t.eng.inspectReqBody && r.Body != nil && r.Body != http.NoBody {
		body, oversized, err := t.readBody(r)
		if err != nil {
			return Result{}, err
		}
		if oversized && t.eng.rejectOversized {
			return Result{}, ErrBodyTooLarge
		}
		if len(body) > heavyBody {
			leave, err := t.eng.enterHeavyLane(r.Context())
			if err != nil {
				return Result{}, err
			}
			defer leave()
		}
		if len(body) > 0 {
			if it, _, err := tx.WriteRequestBody(body); err != nil {
				return Result{}, err
			} else if it != nil {
				return t.interruption(it, "request"), nil
			}
		}
	}

	// Runs even without a body: phase 2 holds the CRS attack rules for the URL,
	// headers and cookies, and the anomaly-score decision itself.
	it, err := tx.ProcessRequestBody()
	if err != nil {
		return Result{}, err
	}
	if it != nil {
		return t.interruption(it, "request"), nil
	}
	return Result{}, nil
}

func (e *Engine) enterHeavyLane(ctx context.Context) (leave func(), err error) {
	timer := time.NewTimer(heavyLaneWait)
	defer timer.Stop()
	select {
	case e.heavyLane <- struct{}{}:
		return func() { <-e.heavyLane }, nil
	case <-timer.C:
	case <-ctx.Done():
	}
	return nil, ErrBusy
}

func (t *Tx) readBody(r *http.Request) (body []byte, oversized bool, err error) {
	limit := t.eng.maxReqText
	if ct := r.Header.Values("Content-Type"); len(ct) == 1 && strings.HasPrefix(strings.ToLower(ct[0]), "multipart/form-data") {
		limit = t.eng.maxReqBody // files are not run through the rules
	}
	body, restore, oversized, err := boundedRead(r.Body, t.hold, r.ContentLength, limit)
	if errors.Is(err, ErrBufferFull) {
		return nil, false, ErrBufferFull
	}
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", ErrBodyRead, err)
	}
	r.Body = restore
	if !oversized {
		r.ContentLength = int64(len(body))
		// Trailers arrive after the body and no rule has seen them.
		r.Trailer = nil
		// Lets the request be sent again when a backend turns out to be gone.
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	}
	return body, oversized, nil
}

// hold counts bytes against the shared buffer until Close. Bytes are counted as
// they arrive, so announcing a large body reserves nothing.
func (t *Tx) hold(n int) error {
	t.held += int64(n)
	if t.eng.buffered.Add(int64(n)) > t.eng.maxBuffered {
		return ErrBufferFull
	}
	return nil
}

// EvaluateResponse runs response-phase inspection on the upstream reply and
// leaves resp.Body holding the complete original body.
func (t *Tx) EvaluateResponse(resp *http.Response) (res Result, err error) {
	defer recoverTo(&res, &err)
	tx := t.tx

	for k, vals := range resp.Header {
		for _, v := range vals {
			tx.AddResponseHeader(k, v)
		}
	}
	if it := tx.ProcessResponseHeaders(resp.StatusCode, resp.Proto); it != nil {
		return t.interruption(it, "response"), nil
	}
	// After a 101 the body is the raw two-way connection, not a payload.
	if resp.StatusCode == http.StatusSwitchingProtocols {
		return Result{}, nil
	}

	// The media type check keeps event streams and downloads from being held back.
	if t.eng.inspectRespBody && resp.Body != nil && tx.IsResponseBodyProcessable() {
		body, restore, _, err := boundedRead(resp.Body, nil, resp.ContentLength, t.eng.maxRespBody)
		if err != nil {
			return Result{}, fmt.Errorf("%w: %w", ErrBodyRead, err)
		}
		resp.Body = restore
		if len(body) > 0 {
			if it, _, err := tx.WriteResponseBody(body); err != nil {
				return Result{}, err
			} else if it != nil {
				return t.interruption(it, "response"), nil
			}
		}
	}

	it, err := tx.ProcessResponseBody()
	if err != nil {
		return Result{}, err
	}
	if it != nil {
		return t.interruption(it, "response"), nil
	}
	return Result{}, nil
}

// Matches lists the rules that fired so far, without the CRS bookkeeping rules
// that say nothing about the request.
func (t *Tx) Matches() []Match {
	if t == nil || t.tx == nil {
		return nil
	}
	var out []Match
	seen := map[int]bool{}
	for _, mr := range t.tx.MatchedRules() {
		id := mr.Rule().ID()
		if mr.Message() == "" || seen[id] || isBookkeeping(id) {
			continue
		}
		seen[id] = true
		out = append(out, Match{ID: id, Msg: mr.Message()})
	}
	return out
}

// isBookkeeping reports whether a rule belongs to the CRS initialization (901),
// blocking-evaluation (949, 959) or correlation (980) files.
func isBookkeeping(id int) bool {
	switch id / 1000 {
	case 901, 949, 959, 980:
		return true
	}
	return false
}

func (t *Tx) interruption(it *types.Interruption, phase string) Result {
	res := Result{Interrupted: true, Phase: phase, RuleID: it.RuleID, Status: it.Status, Msg: it.Data}
	for _, mr := range t.tx.MatchedRules() {
		if mr.Rule().ID() == it.RuleID && mr.Message() != "" {
			res.Msg = mr.Message()
			break
		}
	}
	if it.Action == "redirect" {
		res.Location = it.Data
		if res.Status == 0 {
			res.Status = http.StatusFound
		}
	}
	if res.Status == 0 {
		res.Status = http.StatusForbidden
	}
	return res
}

func recoverTo(res *Result, err *error) {
	if rec := recover(); rec != nil {
		*res = Result{}
		*err = fmt.Errorf("%w: %v", ErrPanic, rec)
	}
}

// boundedRead reads up to limit bytes for inspection and returns a replacement
// body that still yields the entire stream. sizeHint is the declared length, or
// negative when unknown. count, if set, is told of every byte that is kept.
//
// A read error is returned as is, and not treated as the end of the body: a
// client that sends a malformed chunk must not get its request forwarded.
func boundedRead(rc io.ReadCloser, count func(int) error, sizeHint, limit int64) (inspect []byte, restore io.ReadCloser, oversized bool, err error) {
	limit = max(limit, 0)
	var buf bytes.Buffer
	// Sized from the declared length, capped so that a header alone cannot make
	// the proxy reserve the full limit.
	const maxPrealloc = 64 << 10
	buf.Grow(int(min(max(sizeHint, 0), limit, maxPrealloc)) + bytes.MinRead)

	var src io.Reader = rc
	if count != nil {
		src = countedReader{rc, count}
	}
	n, err := buf.ReadFrom(io.LimitReader(src, limit+1))
	if err != nil {
		return nil, nil, false, err
	}
	data := buf.Bytes()
	if n > limit {
		return data[:limit], &joinedBody{io.MultiReader(bytes.NewReader(data), rc), rc}, true, nil
	}
	_ = rc.Close()
	return data, io.NopCloser(bytes.NewReader(data)), false, nil
}

type countedReader struct {
	r     io.Reader
	count func(int) error
}

func (c countedReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if cerr := c.count(n); cerr != nil {
		return n, cerr
	}
	return n, err
}

// joinedBody replays a buffered prefix and closes the stream behind it.
type joinedBody struct {
	io.Reader
	io.Closer
}
