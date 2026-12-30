package waf

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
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
				inspect, restore, oversized, err := boundedRead(in, int64(hint), int64(tc.limit))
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
		if _, _, _, err := boundedRead(in, -1, 1024); !errors.Is(err, broken) {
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
	return config.WAFConfig{Mode: config.ModeBlock, InspectBody: true, MaxBodyBytes: 1 << 20, MaxTextBytes: 128 << 10,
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
