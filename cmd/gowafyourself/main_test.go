package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dboudreau00/GoWAF/internal/config"
)

type instance struct {
	t    *testing.T
	app  *app
	path string
	addr map[string]string
}

// start runs a complete instance on free ports.
func start(t *testing.T, edit func(*config.Config)) *instance {
	t.Helper()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "backend") }))
	t.Cleanup(backend.Close)
	t.Setenv("TEST_PANEL_PASS", "correct horse battery")
	dir := t.TempDir()
	cfg := &config.Config{
		Listen:    config.ListenConfig{HTTP: "127.0.0.1:0", Panel: "127.0.0.1:0"},
		Upstreams: []config.UpstreamConfig{{Host: "app.example.com", Target: backend.URL}},
		Logging:   config.LoggingConfig{DiskPath: filepath.Join(dir, "events.jsonl")},
		Panel:     config.PanelConfig{Enabled: true, User: "admin", Pass: "env:TEST_PANEL_PASS"},
	}
	if edit != nil {
		edit(cfg)
	}
	if err := cfg.Prepare(); err != nil {
		t.Fatal(err)
	}
	in := &instance{t: t, path: filepath.Join(dir, "config.json"), addr: map[string]string{}}
	if err := config.Save(in.path, cfg); err != nil {
		t.Fatal(err)
	}
	var err error
	if in.app, err = newApp(in.path, cfg); err != nil {
		t.Fatal(err)
	}
	servers, err := in.app.listen(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range servers {
		in.addr[s.name] = s.ln.Addr().String()
		go func() { _ = s.serve() }()
	}
	t.Cleanup(func() {
		shutdown(servers)
		_ = in.app.logger.Close()
	})
	return in
}

func (in *instance) get(client *http.Client, url string) (*http.Response, string) {
	in.t.Helper()
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		in.t.Fatal(err)
	}
	req.Host = "app.example.com"
	resp, err := client.Do(req)
	if err != nil {
		in.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func (in *instance) read() string {
	in.t.Helper()
	b, err := os.ReadFile(in.path)
	if err != nil {
		in.t.Fatal(err)
	}
	return string(b)
}

func writeFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const blockSecret = `SecRule REQUEST_FILENAME "@streq /secret" "id:150001,phase:1,deny,status:403"`

func TestReloadAppliesNewRules(t *testing.T) {
	in := start(t, nil)
	status := func() int {
		resp, _ := in.get(http.DefaultClient, "http://"+in.addr["http"]+"/secret")
		return resp.StatusCode
	}
	if got := status(); got != 200 {
		t.Fatalf("before the reload: %d", got)
	}

	rules := filepath.Join(filepath.Dir(in.path), "custom.conf")
	next := *in.app.mgr.Get()
	next.WAF.CustomRulesPath = writeFile(t, rules, blockSecret)
	if err := config.Save(in.path, &next); err != nil {
		t.Fatal(err)
	}
	in.app.reload(in.path)
	if got := status(); got != 403 {
		t.Fatalf("after the reload: %d, want 403", got)
	}

	// Editing the rules badly must leave the working ones in place.
	writeFile(t, rules, "SecRule NONSENSE")
	in.app.reload(in.path)
	if got := status(); got != 403 {
		t.Errorf("after a broken reload: %d, want the previous rules to stay", got)
	}
}

func TestRefusedChangeTouchesNothing(t *testing.T) {
	in := start(t, nil)
	live, file := in.app.mgr.Get(), in.read()

	broken := *live
	broken.WAF.CustomRulesPath = writeFile(t, filepath.Join(t.TempDir(), "bad.conf"), "SecRule NONSENSE")
	if err := in.app.apply(&broken, true); err == nil {
		t.Fatal("rules that do not compile should be refused")
	}
	if in.app.mgr.Get() != live {
		t.Error("the live config changed")
	}
	if in.read() != file {
		t.Error("the file changed, so the next restart would fail")
	}
}

func TestConsoleChangeSurvivesARestart(t *testing.T) {
	in := start(t, nil)
	next := *in.app.mgr.Get()
	next.WAF.Mode = config.ModeDetect
	if err := in.app.apply(&next, true); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(in.path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.WAF.Mode != config.ModeDetect {
		t.Errorf("mode on disk = %q, want detect", cfg.WAF.Mode)
	}
}

func TestPortConflictStopsTheStart(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	in := start(t, nil)
	cfg := *in.app.mgr.Get()
	cfg.Listen.Panel = taken.Addr().String()
	if _, err := in.app.listen(&cfg); err == nil {
		t.Fatal("a port that is in use should be an error")
	}
}

func TestProbe(t *testing.T) {
	in := start(t, nil)
	cfg := *in.app.mgr.Get()
	cfg.Listen.Panel = in.addr["console"]
	if err := config.Save(in.path, &cfg); err != nil {
		t.Fatal(err)
	}
	if err := probe(in.path); err != nil {
		t.Errorf("healthy instance: %v", err)
	}
	cfg.Listen.Panel = "127.0.0.1:1"
	if err := config.Save(in.path, &cfg); err != nil {
		t.Fatal(err)
	}
	if probe(in.path) == nil {
		t.Error("a dead instance should fail the probe")
	}
	for in, want := range map[string]string{":9000": "127.0.0.1:9000", "0.0.0.0:80": "127.0.0.1:80", "10.0.0.1:80": "10.0.0.1:80", "[::]:80": "127.0.0.1:80"} {
		if got := loopback(in); got != want {
			t.Errorf("loopback(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTLSRedirectAndCertificateReload(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writeCert(t, cert, key, 1)
	in := start(t, func(c *config.Config) {
		c.Listen.HTTPS = "127.0.0.1:0"
		c.TLS = config.TLSConfig{Mode: "manual", CertFile: cert, KeyFile: key, RedirectHTTP: true}
	})

	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, _ := in.get(noFollow, "http://"+in.addr["http"]+"/a?b=c")
	if resp.StatusCode != 308 || resp.Header.Get("Location") != "https://app.example.com/a?b=c" {
		t.Errorf("plaintext got %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	serial := func() int64 {
		client := &http.Client{Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // a self-signed test certificate
			ForceAttemptHTTP2: true, DisableKeepAlives: true}}
		resp, body := in.get(client, "https://"+in.addr["https"]+"/")
		if body != "backend" || resp.ProtoMajor != 2 {
			t.Errorf("https got %q over HTTP/%d", body, resp.ProtoMajor)
		}
		return resp.TLS.PeerCertificates[0].SerialNumber.Int64()
	}
	if got := serial(); got != 1 {
		t.Errorf("serial = %d, want 1", got)
	}
	writeCert(t, cert, key, 2)
	in.app.reload(in.path)
	if got := serial(); got != 2 {
		t.Errorf("serial after the renewal = %d, want 2", got)
	}
}

func writeCert(t *testing.T, certPath, keyPath string, serial int64) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "app.example.com"},
		DNSNames: []string{"app.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, certPath, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	writeFile(t, keyPath, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})))
}

func TestNeedsRestart(t *testing.T) {
	base := func() *config.Config {
		return &config.Config{Upstreams: []config.UpstreamConfig{{Host: "a", Target: "http://a"}}}
	}
	for name, tc := range map[string]struct {
		edit func(*config.Config)
		want bool
	}{
		"nothing":         {func(*config.Config) {}, false},
		"waf mode":        {func(c *config.Config) { c.WAF.Mode = "off" }, false},
		"trusted proxies": {func(c *config.Config) { c.Listen.TrustedProxies = []string{"10.0.0.1"} }, false},
		"http address":    {func(c *config.Config) { c.Listen.HTTP = ":81" }, true},
		"log path":        {func(c *config.Config) { c.Logging.DiskPath = "x" }, true},
	} {
		c := base()
		tc.edit(c)
		if got := needsRestart(base(), c); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// The three decision records a change to the log format would break.
func TestLogFormat(t *testing.T) {
	in := start(t, nil)
	in.get(http.DefaultClient, "http://"+in.addr["http"]+"/?q=%3Cscript%3Ealert(1)%3C/script%3E")
	_ = in.app.logger.Close()
	b, err := os.ReadFile(in.app.mgr.Get().Logging.DiskPath)
	if err != nil {
		t.Fatal(err)
	}
	var e map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(b), &e); err != nil {
		t.Fatalf("%v in %q", err, b)
	}
	for _, k := range []string{"time", "requestId", "clientIp", "host", "method", "path", "action", "phase", "ruleId", "rules", "status", "latencyMs", "wafMode"} {
		if _, ok := e[k]; !ok {
			t.Errorf("a block record lacks %q: %s", k, strings.TrimSpace(string(b)))
		}
	}
}

func TestRelativePathsStartAtTheConfig(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(t.TempDir()) // restores the working directory afterwards
	writeFile(t, filepath.Join(dir, "extra.conf"), blockSecret)
	path := writeFile(t, filepath.Join(dir, "config.json"),
		`{"upstreams":[{"host":"a","target":"http://b"}],"waf":{"customRulesPath":"extra.conf"}}`)
	if err := enterConfigDir(&path); err != nil {
		t.Fatal(err)
	}
	if err := check(path); err != nil {
		t.Errorf("started from another folder: %v", err)
	}
}

func TestHealthPath(t *testing.T) {
	in := start(t, func(c *config.Config) { c.Listen.HealthPath = "/lb-check" })
	get := func(path string) (int, string) {
		resp, err := http.Get("http://" + in.addr["http"] + path) // by address, as a load balancer does
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if s, b := get("/lb-check"); s != 200 || b != "ok\n" {
		t.Errorf("health path: %d %q", s, b)
	}
	if s, _ := get("/lb-check/x"); s != http.StatusBadGateway {
		t.Errorf("any other path by address: %d, want 502", s)
	}
}
