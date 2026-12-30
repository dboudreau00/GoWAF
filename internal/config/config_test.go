package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validConfig() *Config {
	c := &Config{
		Upstreams: []UpstreamConfig{{Host: "app.example.com", Target: "http://127.0.0.1:3000"}},
	}
	c.applyDefaults()
	return c
}

func TestDefaultsAreUsable(t *testing.T) {
	c := validConfig()
	if err := c.Validate(); err != nil {
		t.Fatalf("a config with only upstreams set should validate, got: %v", err)
	}
	if c.WAF.Mode != ModeBlock {
		t.Errorf("default waf mode = %q, want %q", c.WAF.Mode, ModeBlock)
	}
	if c.Admission.MaxConcurrent <= 0 {
		t.Error("maxConcurrent should get a positive default")
	}
	if c.Listen.Panel == "" {
		t.Error("the console should get a default bind address")
	}
	if c.WAF.MaxResponseBodyBytes <= 0 {
		t.Error("maxResponseBodyBytes should get a positive default")
	}
}

func TestResponseBodyImpliesResponsePhase(t *testing.T) {
	c := validConfig()
	c.WAF.InspectResponseBody = true
	c.WAF.InspectResponse = false
	c.applyDefaults()
	if !c.WAF.InspectResponse {
		t.Error("inspecting response bodies must imply the response phase runs")
	}
}

func TestValidateRejectsBadInput(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"no upstreams", func(c *Config) { c.Upstreams = nil }},
		{"empty host", func(c *Config) { c.Upstreams[0].Host = "" }},
		{"no target", func(c *Config) { c.Upstreams[0].Target = ""; c.Upstreams[0].Targets = nil }},
		{"bad target url", func(c *Config) { c.Upstreams[0].Target = "not-a-url" }},
		{"bad waf mode", func(c *Config) { c.WAF.Mode = "maybe" }},
		{"bad upstream mode", func(c *Config) { c.Upstreams[0].WAF = "sometimes" }},
		{"bad tls mode", func(c *Config) { c.TLS.Mode = "wishful" }},
		{"paranoia too high", func(c *Config) { c.WAF.ParanoiaLevel = 9 }},
		{"concurrency zero", func(c *Config) { c.Admission.MaxConcurrent = 0 }},
		{"threshold above one", func(c *Config) { c.Breaker.ErrorThreshold = 1.5 }},
		{"host with a port", func(c *Config) { c.Upstreams[0].Host = "app.example.com:80" }},
		{"host with a scheme", func(c *Config) { c.Upstreams[0].Host = "http://app.example.com" }},
		{"target scheme", func(c *Config) { c.Upstreams[0].Target = "ftp://127.0.0.1" }},
		{"unknown sink", func(c *Config) { c.Logging.Sink = "kafka" }},
		{"s3 without a bucket", func(c *Config) { c.Logging.Sink = "s3" }},
		{"unknown body limit action", func(c *Config) { c.WAF.BodyLimitAction = "truncate" }},
		{"method that would break out of the directive", func(c *Config) { c.WAF.AllowedMethods = []string{"GET'\""} }},
		{"health path without a slash", func(c *Config) { c.Listen.HealthPath = "healthz" }},
		{"content type that would break out of the directive", func(c *Config) { c.WAF.AllowedContentTypes = []string{"text/plain|'\""} }},
		{"buffer smaller than one body", func(c *Config) { c.WAF.MaxBufferBytes = 1 }},
		{"redirect without tls", func(c *Config) { c.TLS.RedirectHTTP = true }},
		{"https listener without tls", func(c *Config) { c.Listen.HTTP, c.Listen.HTTPS = "", ":443" }},
		{"panel without a user", func(c *Config) { c.Panel.Enabled = true }},
		{"duplicate hosts", func(c *Config) {
			c.Upstreams = append(c.Upstreams, UpstreamConfig{
				Host: "APP.example.com", Target: "http://127.0.0.1:4000"})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			tc.mutate(c)
			if err := c.Validate(); err == nil {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}
}

func TestManualTLSRequiresCertAndKey(t *testing.T) {
	c := validConfig()
	c.TLS.Mode = "manual"
	c.Listen.HTTPS = ":8443"
	if err := c.Validate(); err == nil {
		t.Fatal("manual TLS without cert/key should be rejected")
	}
	c.TLS.CertFile, c.TLS.KeyFile = "cert.pem", "key.pem"
	if err := c.Validate(); err != nil {
		t.Fatalf("manual TLS with cert/key should validate, got: %v", err)
	}
}

func TestTLSRequiresHTTPSListener(t *testing.T) {
	c := validConfig()
	c.TLS.Mode = "acme"
	c.Listen.HTTPS = ""
	if err := c.Validate(); err == nil {
		t.Fatal("enabling TLS without an https listen address should be rejected")
	}
}

func TestBackendsPrefersTargetsList(t *testing.T) {
	u := UpstreamConfig{Target: "http://a", Targets: []string{"http://b", "http://c"}}
	got := u.Backends()
	if len(got) != 2 || got[0] != "http://b" {
		t.Fatalf("Backends() = %v, want the targets list to win", got)
	}
	single := UpstreamConfig{Target: "http://a"}
	if got := single.Backends(); len(got) != 1 || got[0] != "http://a" {
		t.Fatalf("Backends() = %v, want the single target", got)
	}
	if got := (UpstreamConfig{}).Backends(); len(got) != 0 {
		t.Fatalf("Backends() = %v, want empty when nothing is configured", got)
	}
}

func TestEffectiveModeOverride(t *testing.T) {
	c := validConfig()
	c.WAF.Mode = ModeBlock
	if got := c.EffectiveMode(UpstreamConfig{}); got != ModeBlock {
		t.Errorf("an upstream with no mode should inherit the global one, got %q", got)
	}
	if got := c.EffectiveMode(UpstreamConfig{WAF: ModeDetect}); got != ModeDetect {
		t.Errorf("an upstream mode should override the global one, got %q", got)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	orig := validConfig()
	orig.WAF.Mode = ModeDetect
	orig.Admission.MaxConcurrent = 42
	orig.WAF.InspectResponse = true
	if err := Save(path, orig); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.WAF.Mode != ModeDetect {
		t.Errorf("mode did not survive the round trip: %q", loaded.WAF.Mode)
	}
	if loaded.Admission.MaxConcurrent != 42 {
		t.Errorf("maxConcurrent did not survive the round trip: %d", loaded.Admission.MaxConcurrent)
	}
	if !loaded.WAF.InspectResponse {
		t.Error("inspectResponse did not survive the round trip")
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	body := `{"upstreams":[{"host":"a.example.com","target":"http://127.0.0.1:1"}],"nonsense":true}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("a typo'd config key should be reported, not silently ignored")
	}
	if err := os.WriteFile(path, []byte(strings.Replace(body, `,"nonsense":true`, "", 1)+"{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("data after the document should be reported")
	}
}

func TestSaveKeepsTheReferenceAndNotTheSecret(t *testing.T) {
	t.Setenv("TEST_PANEL_PASS", "correct horse battery")
	path := filepath.Join(t.TempDir(), "config.json")
	c := validConfig()
	c.Panel = PanelConfig{Enabled: true, User: "admin", Pass: "env:TEST_PANEL_PASS"}
	if err := c.Prepare(); err != nil {
		t.Fatal(err)
	}
	if c.Panel.Password() != "correct horse battery" {
		t.Fatalf("password resolved to %q", c.Panel.Password())
	}
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "correct horse") || !strings.Contains(string(b), "env:TEST_PANEL_PASS") {
		t.Errorf("saved config should hold the reference only: %s", b)
	}
	if left, _ := filepath.Glob(path + ".*"); len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

func TestSecretReferences(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pass")
	if err := os.WriteFile(file, []byte("from a mounted file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_SHORT", "short")
	for ref, want := range map[string]string{
		"file:" + file:          "from a mounted file",
		"file:" + file + "nope": "",
		"env:TEST_UNSET":        "",
		"env:TEST_SHORT":        "",
		"env:":                  "",
		"a literal password":    "",
		"":                      "",
	} {
		c := validConfig()
		c.Panel = PanelConfig{Enabled: true, User: "admin", Pass: ref}
		err := c.Prepare()
		if (err == nil) != (want != "") || c.Panel.Password() != want && want != "" {
			t.Errorf("%q: got %q, %v", ref, c.Panel.Password(), err)
		}
		if err != nil && ref != "" && strings.Contains(err.Error(), "literal password") {
			t.Errorf("the error repeats the secret: %v", err)
		}
	}
}

func TestTrustedPrefixes(t *testing.T) {
	got, err := ListenConfig{TrustedProxies: []string{"10.1.2.3/8", "192.0.2.1", "2001:db8::/32"}}.TrustedPrefixes()
	if err != nil {
		t.Fatal(err)
	}
	if s := fmt.Sprint(got); s != "[10.0.0.0/8 192.0.2.1/32 2001:db8::/32]" {
		t.Errorf("got %s", s)
	}
	if _, err := (ListenConfig{TrustedProxies: []string{"loadbalancer"}}).TrustedPrefixes(); err == nil {
		t.Error("a hostname should be rejected")
	}
}

func TestExampleConfigsAreValid(t *testing.T) {
	t.Setenv("GOWAF_PANEL_PASS", "only-for-this-test")
	for _, p := range []string{"../../config.example.json", "../../deploy/config.production.json", "../../deploy/demo/config.json"} {
		if _, err := Load(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

// A short config must not be a less safe one.
func TestLeftOutSettingsStayOn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	load := func(extra string) *Config {
		t.Helper()
		if err := os.WriteFile(path, []byte(`{"upstreams":[{"host":"a","target":"http://b"}]`+extra+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, extra := range []string{"", `,"waf":{"mode":"block"},"breaker":{},"logging":{"sink":"disk"}`} {
		c := load(extra)
		if !c.WAF.InspectBody || !c.Breaker.Enabled || c.Logging.RotateMB == 0 || c.Logging.MaxFiles == 0 {
			t.Errorf("%q: inspectBody=%v breaker=%v rotateMB=%d maxFiles=%d", extra,
				c.WAF.InspectBody, c.Breaker.Enabled, c.Logging.RotateMB, c.Logging.MaxFiles)
		}
	}
	c := load(`,"waf":{"inspectBody":false},"breaker":{"enabled":false},"logging":{"rotateMB":0,"maxFiles":0}`)
	if c.WAF.InspectBody || c.Breaker.Enabled || c.Logging.RotateMB != 0 || c.Logging.MaxFiles != 0 {
		t.Error("an explicit choice should be kept")
	}
}
