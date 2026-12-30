package waf

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/dboudreau00/GoWAF/internal/config"
)

func TestBoundedRead(t *testing.T) {
	for _, tc := range []struct {
		name          string
		size, limit   int
		wantInspected int
		wantOversized bool
	}{
		{"fits", 11, 1024, 11, false},
		{"exactly at the limit", 64, 64, 64, false},
		{"oversized", 5000, 1000, 1000, true},
		{"empty", 0, 1024, 0, false},
		{"zero limit", 7, 0, 0, true},
	} {
		for _, hint := range []int{tc.size, -1} {
			t.Run(fmt.Sprintf("%s, length hint %d", tc.name, hint), func(t *testing.T) {
				var body strings.Builder
				for i := range tc.size {
					body.WriteByte(byte('a' + i%26))
				}
				in := &closeRecorder{Reader: strings.NewReader(body.String())}
				inspect, restore, oversized, err := boundedRead(in, nil, int64(hint), int64(tc.limit))
				if err != nil {
					t.Fatal(err)
				}
				if len(inspect) != tc.wantInspected || oversized != tc.wantOversized {
					t.Errorf("inspected %d (oversized %v), want %d (%v)", len(inspect), oversized, tc.wantInspected, tc.wantOversized)
				}
				forwarded, err := io.ReadAll(restore)
				if err != nil || string(forwarded) != body.String() {
					t.Errorf("forwarded %d bytes (%v), want all %d unchanged", len(forwarded), err, tc.size)
				}
				_ = restore.Close()
				if !in.closed {
					t.Error("the original body was never closed")
				}
			})
		}
	}
}

func TestBoundedReadReportsABrokenBody(t *testing.T) {
	for _, broken := range []error{io.ErrUnexpectedEOF, errors.New("invalid byte in chunk length")} {
		in := io.NopCloser(io.MultiReader(strings.NewReader("half of it"), iotest.ErrReader(broken)))
		if _, _, _, err := boundedRead(in, nil, -1, 1024); !errors.Is(err, broken) {
			t.Errorf("err = %v, want %v: a broken body must not pass for a complete one", err, broken)
		}
	}
}

type closeRecorder struct {
	io.Reader
	closed bool
}

func (c *closeRecorder) Close() error { c.closed = true; return nil }

func baseConfig() config.WAFConfig {
	return config.WAFConfig{Mode: config.ModeBlock, InspectBody: true, MaxBodyBytes: 1 << 20, MaxTextBytes: 128 << 10, MaxBufferBytes: 64 << 20,
		MaxResponseBodyBytes: 1 << 19, ParanoiaLevel: 1, AnomalyThreshold: 5}
}

func evaluate(t *testing.T, e *Engine, r *http.Request) (Result, []Match) {
	t.Helper()
	r.Host = "app.example.com"
	for k, v := range map[string]string{"User-Agent": "Mozilla/5.0", "Accept": "*/*"} {
		if r.Header.Get(k) == "" {
			r.Header.Set(k, v)
		}
	}
	tx := e.NewTx()
	defer tx.Close()
	res, err := tx.EvaluateRequest(r, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	return res, tx.Matches()
}

func TestConfigReachesTheRules(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(name, rules string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(rules), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	get := func(target string) *http.Request { return httptest.NewRequest("GET", target, nil) }
	const xss = "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"

	for _, tc := range []struct {
		name    string
		edit    func(*config.WAFConfig)
		req     func() *http.Request
		blocked bool
	}{
		{"xss by default", nil, func() *http.Request { return get(xss) }, true},
		{"higher threshold lets it by", func(c *config.WAFConfig) { c.AnomalyThreshold = 100 },
			func() *http.Request { return get(xss) }, false},
		{"exclusions load before the rules they affect",
			func(c *config.WAFConfig) {
				c.ExclusionsPath = write("before.conf", `SecRule REQUEST_FILENAME "@streq /search" "id:100001,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=attack-xss;ARGS:q"`)
			},
			func() *http.Request { return get(xss) }, false},
		{"and stay limited to their path",
			func(c *config.WAFConfig) {
				c.ExclusionsPath = write("before2.conf", `SecRule REQUEST_FILENAME "@streq /other" "id:100001,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=attack-xss;ARGS:q"`)
			},
			func() *http.Request { return get(xss) }, true},
		{"custom rule", func(c *config.WAFConfig) {
			c.CustomRulesPath = write("after.conf", `SecRule REQUEST_FILENAME "@streq /secret" "id:150001,phase:1,deny,status:403"`)
		}, func() *http.Request { return get("/secret") }, true},
		{"DELETE by default", nil, func() *http.Request { return httptest.NewRequest("DELETE", "/a", nil) }, true},
		{"DELETE when allowed", func(c *config.WAFConfig) { c.AllowedMethods = []string{"GET", "DELETE"} },
			func() *http.Request { return httptest.NewRequest("DELETE", "/a", nil) }, false},
		{"body without a content type", nil, func() *http.Request {
			return httptest.NewRequest("POST", "/", strings.NewReader("q=<script>alert(1)</script>"))
		}, true},
		{"chunked JSON", nil, func() *http.Request {
			r := httptest.NewRequest("POST", "/", strings.NewReader(`{"a":1}`))
			r.Header.Set("Content-Type", "application/json")
			r.ContentLength, r.TransferEncoding = -1, []string{"chunked"}
			return r
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := baseConfig()
			if tc.edit != nil {
				tc.edit(&cfg)
			}
			e, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if res, matches := evaluate(t, e, tc.req()); res.Interrupted != tc.blocked {
				t.Errorf("blocked = %v, want %v (matches %v)", res.Interrupted, tc.blocked, matches)
			}
		})
	}
}

// Text costs microseconds of CPU per byte, so each way of sending a lot of it
// has to be cut off before the rules run. Files are not text.
func TestTextLimit(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	cfg.MaxTextBytes = 4 << 10
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("Just a normal comment. ", 300)
	multipart := func(disposition string) string {
		return "--XX\r\nContent-Disposition: form-data; " + disposition + "\r\n\r\n" + long + "\r\n--XX--\r\n"
	}
	for _, tc := range []struct {
		name, contentType, body string
		refused                 bool
	}{
		{"form", "application/x-www-form-urlencoded", "c=" + strings.ReplaceAll(long, " ", "+"), true},
		{"json", "application/json", `{"c":"` + long + `"}`, true},
		{"xml", "text/xml", "<a>" + long + "</a>", true},
		{"multipart text field", "multipart/form-data; boundary=XX", multipart(`name="c"`), true},
		{"multipart file", "multipart/form-data; boundary=XX", multipart(`name="c"; filename="a.txt"`), false},
		{"small form", "application/x-www-form-urlencoded", "c=hello", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/", strings.NewReader(tc.body))
			r.Host = "app.example.com"
			r.Header = http.Header{"Content-Type": {tc.contentType}, "User-Agent": {"Mozilla/5.0"}, "Accept": {"*/*"}}
			tx := e.NewTx()
			defer tx.Close()
			res, err := tx.EvaluateRequest(r, "192.0.2.1")
			refused := errors.Is(err, ErrBodyTooLarge) || (err == nil && res.Interrupted && res.Status == http.StatusRequestEntityTooLarge)
			if refused != tc.refused || (!refused && (err != nil || res.Interrupted)) {
				t.Errorf("refused = %v, want %v (%+v, %v)", refused, tc.refused, res, err)
			}
		})
	}
}

func TestLargeBodiesWaitInTheirOwnLane(t *testing.T) {
	t.Parallel()
	e, err := New(baseConfig())
	if err != nil {
		t.Fatal(err)
	}
	for range cap(e.heavyLane) {
		e.heavyLane <- struct{}{} // as if other large bodies were being inspected
	}
	post := func(n int) error {
		r := httptest.NewRequest("POST", "/", strings.NewReader("c="+strings.Repeat("a", n)))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tx := e.NewTx()
		defer tx.Close()
		_, err := tx.EvaluateRequest(r, "192.0.2.1")
		return err
	}
	if err := post(100); err != nil {
		t.Errorf("a small body got %v, want it to pass by the queue", err)
	}
	if err := post(heavyBody + 1); !errors.Is(err, ErrBusy) {
		t.Errorf("a large body got %v, want ErrBusy", err)
	}
	<-e.heavyLane
	if err := post(heavyBody + 1); err != nil {
		t.Errorf("a large body got %v once the lane had room", err)
	}
	if n := len(e.heavyLane); n != cap(e.heavyLane)-1 {
		t.Errorf("%d places taken, want the last one returned", n)
	}
}

func TestBadRulesAreAnError(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	cfg.CustomRulesPath = filepath.Join(t.TempDir(), "bad.conf")
	if _, err := New(cfg); err == nil {
		t.Error("a missing rules file should be an error")
	}
	if err := os.WriteFile(cfg.CustomRulesPath, []byte("SecRule NONSENSE"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(cfg); err == nil {
		t.Error("a rules file that does not parse should be an error")
	}
}

func TestFingerprint(t *testing.T) {
	cfg := baseConfig()
	cfg.CustomRulesPath = filepath.Join(t.TempDir(), "rules.conf")
	base := Fingerprint(cfg)

	mode := cfg
	mode.Mode = config.ModeDetect
	if Fingerprint(mode) != base {
		t.Error("switching mode should not force a rebuild")
	}
	for name, edit := range map[string]func(*config.WAFConfig){
		"paranoiaLevel":       func(c *config.WAFConfig) { c.ParanoiaLevel = 2 },
		"maxTextBytes":        func(c *config.WAFConfig) { c.MaxTextBytes = 1 },
		"allowedContentTypes": func(c *config.WAFConfig) { c.AllowedContentTypes = []string{"text/plain"} },
		"allowedMethods":      func(c *config.WAFConfig) { c.AllowedMethods = []string{"GET"} },
		"exclusionsPath":      func(c *config.WAFConfig) { c.ExclusionsPath = "x" },
		"bodyLimitAction":     func(c *config.WAFConfig) { c.BodyLimitAction = config.BodyLimitPartial },
		"inspectResponseBody": func(c *config.WAFConfig) { c.InspectResponseBody = true },
	} {
		c := cfg
		edit(&c)
		if Fingerprint(c) == base {
			t.Errorf("changing %s should force a rebuild", name)
		}
	}
	if err := os.WriteFile(cfg.CustomRulesPath, []byte("# edited"), 0o600); err != nil {
		t.Fatal(err)
	}
	if Fingerprint(cfg) == base {
		t.Error("editing the rules file in place should force a rebuild")
	}
}

// Accepting a content type must never mean that its body goes by unseen.
func TestContentTypes(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	cfg.AllowedMethods = []string{"POST"}
	standard, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.AllowedContentTypes = []string{"text/plain", "application/graphql"}
	extended, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	post := func(e *Engine, contentType, body string) bool {
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		res, _ := evaluate(t, e, r)
		return res.Interrupted
	}
	const attack = `<script>alert(document.cookie)</script>`
	for _, ct := range contentTypes {
		if !strings.HasSuffix(ct, "json") {
			continue
		}
		if post(standard, ct, `{"data":{"name":"Desk lamp"}}`) {
			t.Errorf("%s: a harmless body was blocked", ct)
		}
		if !post(standard, ct, `{"data":{"name":"`+attack+`"}}`) {
			t.Errorf("%s: an attack in the body got through", ct)
		}
	}
	for _, ct := range cfg.AllowedContentTypes {
		if !post(standard, ct, "hello") || post(extended, ct, "hello") {
			t.Errorf("%s should be accepted only when it is allowed", ct)
		}
		if !post(extended, ct, attack) {
			t.Errorf("%s: an attack in the body got through", ct)
		}
	}
}

// The examples in the shipped file have to work once they are uncommented.
func TestShippedExclusionExamples(t *testing.T) {
	t.Parallel()
	shipped, err := os.ReadFile("../../rules/exclusions.conf")
	if err != nil {
		t.Fatal(err)
	}
	var active strings.Builder
	in := false
	for line := range strings.Lines(string(shipped)) {
		text, _ := strings.CutPrefix(line, "# ")
		if strings.HasPrefix(text, "SecRule") || in {
			active.WriteString(text)
			in = strings.HasSuffix(strings.TrimSpace(text), "\\")
		}
	}
	if n := strings.Count(active.String(), "SecRule"); n != 5 {
		t.Fatalf("found %d examples, want 5", n)
	}
	cfg := baseConfig()
	before, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ExclusionsPath = filepath.Join(t.TempDir(), "active.conf")
	if err := os.WriteFile(cfg.ExclusionsPath, []byte(active.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	after, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	const form, js = "application/x-www-form-urlencoded", "application/json"
	for _, tc := range []struct {
		name, path, contentType, body string
		blockedAfter                  bool
	}{
		{"strong password", "/login", form, "user=a&password=" + url.QueryEscape("x'--;#$(9)Zz!|`"), false},
		{"attack beside the password", "/login", form, "password=a&user=" + url.QueryEscape("' OR 1=1 UNION SELECT 1--"), true},
		{"rich text", "/articles/save", form, "body=" + url.QueryEscape(`<p style="color:red"><img src="a.png" onerror=""></p>`), false},
		{"rich text elsewhere", "/comments", form, "body=" + url.QueryEscape(`<p style="color:red"><img src="a.png" onerror=""></p>`), true},
		{"graphql query", "/graphql", js, `{"query":"query { user(id: 1) { name orders(first: 5) { total } } }"}`, false},
		{"attack in a graphql variable", "/graphql", js, `{"query":"query { a }","variables":{"id":"' UNION SELECT password FROM users--"}}`, true},
		{"csp report", "/csp", "application/csp-report", `{"csp-report":{"blocked-uri":"inline"}}`, false},
	} {
		req := func() *http.Request {
			r := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
			r.Header.Set("Content-Type", tc.contentType)
			return r
		}
		if res, _ := evaluate(t, before, req()); !res.Interrupted {
			t.Errorf("%s: not blocked to begin with, so the example is not needed", tc.name)
		}
		if res, m := evaluate(t, after, req()); res.Interrupted != tc.blockedAfter {
			t.Errorf("%s: blocked = %v, want %v %v", tc.name, res.Interrupted, tc.blockedAfter, m)
		}
	}
}

func TestBodyBufferIsShared(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	cfg.MaxBodyBytes, cfg.MaxBufferBytes = 40<<10, 100<<10
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	upload := func() (*Tx, error) {
		body := "--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"\r\n\r\n" + strings.Repeat("x", 39<<10) + "\r\n--XX--\r\n"
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		r.Host = "app.example.com"
		r.Header = http.Header{"Content-Type": {"multipart/form-data; boundary=XX"}, "User-Agent": {"x"}, "Accept": {"*/*"}}
		tx := e.NewTx()
		_, err := tx.EvaluateRequest(r, "192.0.2.1")
		return tx, err
	}
	first, err1 := upload()
	second, err2 := upload()
	if err1 != nil || err2 != nil {
		t.Fatalf("two uploads fit: %v %v", err1, err2)
	}
	third, err := upload()
	if !errors.Is(err, ErrBufferFull) {
		t.Fatalf("third upload: %v, want ErrBufferFull", err)
	}
	third.Close()
	first.Close()
	if tx, err := upload(); err != nil {
		t.Errorf("after one left: %v", err)
	} else {
		tx.Close()
	}
	second.Close()
	second.Close()
	if n := e.buffered.Load(); n != 0 {
		t.Errorf("%d bytes still counted after everything closed", n)
	}
}
