// Package config defines the on-disk configuration schema and a thread-safe
// holder that supports atomic hot-reload.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
)

// Config is the full configuration document (serialized as JSON on disk).
type Config struct {
	Listen    ListenConfig     `json:"listen"`
	TLS       TLSConfig        `json:"tls"`
	Timeouts  TimeoutConfig    `json:"timeouts"`
	Upstreams []UpstreamConfig `json:"upstreams"`
	Admission AdmissionConfig  `json:"admission"`
	Breaker   BreakerConfig    `json:"breaker"`
	WAF       WAFConfig        `json:"waf"`
	Logging   LoggingConfig    `json:"logging"`
	Panel     PanelConfig      `json:"panel"`
}

type ListenConfig struct {
	HTTP  string `json:"http"`  // e.g. ":8080" ("" disables the plaintext listener)
	HTTPS string `json:"https"` // e.g. ":8443" ("" disables the TLS listener)
	Panel string `json:"panel"` // e.g. "127.0.0.1:9000" (keep on loopback)

	// Peers whose X-Forwarded-For is believed. Leave empty when clients connect
	// directly: anyone listed here can choose the client IP that gets logged.
	TrustedProxies []string `json:"trustedProxies"`

	// Optional path that is answered with "ok" on the traffic ports, for load
	// balancers. They check by address, which matches no upstream host.
	HealthPath string `json:"healthPath"`
}

// TLSConfig selects how the HTTPS listener obtains certificates.
//
//	mode "off"    -> no HTTPS listener
//	mode "manual" -> load CertFile/KeyFile from disk (re-read on SIGHUP)
//	mode "acme"   -> CertMagic provisions a certificate per upstream host
type TLSConfig struct {
	Mode          string `json:"mode"`
	CertFile      string `json:"certFile"`
	KeyFile       string `json:"keyFile"`
	RedirectHTTP  bool   `json:"redirectHttp"` // answer plaintext requests with a redirect to https
	ACMEEmail     string `json:"acmeEmail"`
	ACMEStaging   bool   `json:"acmeStaging"`   // use the Let's Encrypt staging endpoint while testing
	ACMEDirectory string `json:"acmeDirectory"` // optional; directory URL of another ACME CA
	ACMECacheDir  string `json:"acmeCacheDir"`  // where certificates and keys are stored
}

type TimeoutConfig struct {
	ReadHeaderMs     int `json:"readHeaderMs"`     // time allowed to send request headers
	ReadBodyMs       int `json:"readBodyMs"`       // time allowed to send a body that is being inspected
	IdleMs           int `json:"idleMs"`           // keep-alive connection idle time
	UpstreamHeaderMs int `json:"upstreamHeaderMs"` // time a backend may take to start answering
}

// UpstreamConfig maps an inbound Host header to one or more backend targets.
type UpstreamConfig struct {
	Host    string   `json:"host"`          // e.g. "app.example.com"
	Target  string   `json:"target"`        // single backend, e.g. "http://127.0.0.1:3000"
	Targets []string `json:"targets"`       // optional pool for round-robin load balancing
	WAF     string   `json:"waf,omitempty"` // "" inherits global; else "block"|"detect"|"off"
	Bypass  bool     `json:"bypass"`        // per-upstream bridge (force passthrough)
}

// Backends returns the effective target list (Targets if set, else the single Target).
func (u UpstreamConfig) Backends() []string {
	if len(u.Targets) > 0 {
		return u.Targets
	}
	if u.Target != "" {
		return []string{u.Target}
	}
	return nil
}

type AdmissionConfig struct {
	MaxConcurrent  int `json:"maxConcurrent"`  // in-flight requests allowed to reach the WAF/upstream
	QueueSize      int `json:"queueSize"`      // waiting room depth once MaxConcurrent is saturated
	QueueTimeoutMs int `json:"queueTimeoutMs"` // max time a request may wait in the queue
}

type BreakerConfig struct {
	Enabled        bool    `json:"enabled"`
	WindowSize     int     `json:"windowSize"`     // most recent outcomes considered per backend
	WindowMs       int     `json:"windowMs"`       // outcomes older than this are ignored
	ErrorThreshold float64 `json:"errorThreshold"` // 0..1; trip when error ratio exceeds this
	CooldownMs     int     `json:"cooldownMs"`     // open duration before a half-open probe
	MinRequests    int     `json:"minRequests"`    // min samples before the breaker may trip
}

// WAF enforcement postures.
const (
	ModeBlock  = "block"  // matched requests are rejected
	ModeDetect = "detect" // matched requests are logged but allowed through
	ModeOff    = "off"    // WAF evaluation skipped entirely
)

// What to do with a request body over one of the limits.
const (
	BodyLimitReject  = "reject"  // answer 413
	BodyLimitPartial = "partial" // inspect up to the limit and forward everything
)

type WAFConfig struct {
	Mode            string `json:"mode"`            // block|detect|off (global default)
	InspectBody     bool   `json:"inspectBody"`     // buffer & inspect request bodies
	MaxBodyBytes    int64  `json:"maxBodyBytes"`    // cap on buffered request body (bytes)
	MaxTextBytes    int64  `json:"maxTextBytes"`    // cap on body text run through the rules; uploaded files do not count
	MaxBufferBytes  int64  `json:"maxBufferBytes"`  // cap on all request bodies held in memory at once
	BodyLimitAction string `json:"bodyLimitAction"` // reject|partial

	// Response-phase inspection. Body inspection additionally buffers up to
	// MaxResponseBodyBytes per response, so it is opt-in.
	InspectResponse          bool  `json:"inspectResponse"`
	InspectResponseBody      bool  `json:"inspectResponseBody"`
	MaxResponseBodyBytes     int64 `json:"maxResponseBodyBytes"`
	OutboundAnomalyThreshold int   `json:"outboundAnomalyThreshold"` // 0 = CRS default

	ParanoiaLevel    int      `json:"paranoiaLevel"`    // CRS paranoia level 1..4
	AnomalyThreshold int      `json:"anomalyThreshold"` // CRS inbound anomaly score threshold
	AllowedMethods   []string `json:"allowedMethods"`   // empty = CRS default (GET HEAD POST OPTIONS)
	ExclusionsPath   string   `json:"exclusionsPath"`   // optional SecLang file loaded before the CRS
	CustomRulesPath  string   `json:"customRulesPath"`  // optional SecLang file loaded after the CRS

	AllowedContentTypes []string `json:"allowedContentTypes"` // accepted besides forms, uploads, XML and JSON

	FailOpen           bool `json:"failOpen"`           // forward uninspected when the engine itself errors
	AutoBypassOnPanics int  `json:"autoBypassOnPanics"` // if >0, open the bridge after N WAF panics
}

type LoggingConfig struct {
	Sink            string   `json:"sink"`            // "disk"|"s3"|"both"|"stdout"|"none"
	DiskPath        string   `json:"diskPath"`        // JSONL file path for the disk sink
	RotateMB        int      `json:"rotateMB"`        // rotate the disk file at this size (0=never)
	MaxFiles        int      `json:"maxFiles"`        // rotated files to keep (0=all)
	FlushIntervalMs int      `json:"flushIntervalMs"` // max latency before buffered events are flushed
	BufferSize      int      `json:"bufferSize"`      // in-memory event channel capacity
	RedactParams    []string `json:"redactParams"`    // extra query parameters whose values are not logged
	S3              S3Config `json:"s3"`
}

type S3Config struct {
	Bucket          string `json:"bucket"`
	Region          string `json:"region"`
	Prefix          string `json:"prefix"`          // key prefix, e.g. "waf-logs/"
	AccessKeyID     string `json:"accessKeyId"`     // optional; empty => default AWS cred chain (env/role)
	SecretAccessKey string `json:"secretAccessKey"` // "env:NAME" or "file:/path"
	Endpoint        string `json:"endpoint"`        // optional; for S3-compatible stores (MinIO, R2)
	BatchSize       int    `json:"batchSize"`       // events per uploaded object
	FlushIntervalMs int    `json:"flushIntervalMs"` // max latency before a partial batch is uploaded

	secret string
}

// Secret returns the resolved secret access key.
func (s S3Config) Secret() string { return s.secret }

type PanelConfig struct {
	Enabled bool   `json:"enabled"`
	User    string `json:"user"`
	Pass    string `json:"pass"` // "env:NAME" or "file:/path"

	password string
}

// Password returns the resolved console password.
func (p PanelConfig) Password() string { return p.password }

// MinPasswordLen is the shortest console password that is accepted.
const MinPasswordLen = 12

// Load reads and parses a config file, then applies defaults and validates it.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	// Set before decoding, so that a setting that is left out is not off.
	var c Config
	c.WAF.InspectBody = true
	c.Breaker.Enabled = true
	c.Logging.RotateMB, c.Logging.MaxFiles = 50, 5
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("parse config: unexpected data after the JSON document")
	}
	if err := c.Prepare(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Save atomically writes the config back to disk. The directory must be
// writable, because the file is replaced and not rewritten in place.
func Save(path string, c *Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("save config: %w", err)
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(b, '\n'))
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		return fmt.Errorf("save config: %w", err)
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return fmt.Errorf("save config: %w", err)
	}
	return nil
}

// Prepare applies defaults, validates, and resolves secret references. A config
// must be prepared before any component uses it.
func (c *Config) Prepare() error {
	c.applyDefaults()
	if err := c.Validate(); err != nil {
		return err
	}
	return c.resolveSecrets()
}

func (c *Config) applyDefaults() {
	if c.Listen.HTTP == "" && c.Listen.HTTPS == "" {
		c.Listen.HTTP = ":8080"
	}
	defaultStr(&c.Listen.Panel, "127.0.0.1:9000")
	defaultStr(&c.TLS.Mode, "off")
	defaultStr(&c.TLS.ACMECacheDir, "./certs")

	defaultInt(&c.Timeouts.ReadHeaderMs, 10_000)
	defaultInt(&c.Timeouts.ReadBodyMs, 30_000)
	defaultInt(&c.Timeouts.IdleMs, 120_000)
	defaultInt(&c.Timeouts.UpstreamHeaderMs, 60_000)

	defaultInt(&c.Admission.MaxConcurrent, 256)
	c.Admission.QueueSize = max(c.Admission.QueueSize, 0)
	defaultInt(&c.Admission.QueueTimeoutMs, 3000)

	defaultInt(&c.Breaker.WindowSize, 50)
	defaultInt(&c.Breaker.WindowMs, 30_000)
	if c.Breaker.ErrorThreshold <= 0 {
		c.Breaker.ErrorThreshold = 0.5
	}
	defaultInt(&c.Breaker.CooldownMs, 10_000)
	defaultInt(&c.Breaker.MinRequests, 20)

	defaultStr(&c.WAF.Mode, ModeBlock)
	defaultStr(&c.WAF.BodyLimitAction, BodyLimitReject)
	defaultInt(&c.WAF.MaxBodyBytes, 1<<20)
	defaultInt(&c.WAF.MaxTextBytes, 128<<10)
	defaultInt(&c.WAF.MaxBufferBytes, max(128<<20, 2*c.WAF.MaxBodyBytes))
	defaultInt(&c.WAF.MaxResponseBodyBytes, 512<<10)
	if c.WAF.InspectResponseBody {
		c.WAF.InspectResponse = true
	}
	defaultInt(&c.WAF.ParanoiaLevel, 1)
	defaultInt(&c.WAF.AnomalyThreshold, 5)

	defaultStr(&c.Logging.Sink, "disk")
	defaultStr(&c.Logging.DiskPath, "./logs/events.jsonl")
	defaultInt(&c.Logging.FlushIntervalMs, 1000)
	defaultInt(&c.Logging.BufferSize, 4096)
	defaultInt(&c.Logging.S3.BatchSize, 500)
	defaultInt(&c.Logging.S3.FlushIntervalMs, 5000)
	defaultStr(&c.Logging.S3.Prefix, "waf-logs/")
}

func defaultStr(p *string, v string) {
	if *p == "" {
		*p = v
	}
}

func defaultInt[T int | int64](p *T, v T) {
	if *p <= 0 {
		*p = v
	}
}

// Coraza refuses body limits above this.
const maxBodyLimit = 1 << 30

// Keep in step with admission.MaxCapacity, which this package does not import.
const maxConcurrentCeiling = 65536

var (
	methodToken = regexp.MustCompile(`^[A-Z]+$`)
	mediaType   = regexp.MustCompile(`^[a-z0-9][a-z0-9!#&^_.+-]*/[a-z0-9][a-z0-9!#&^_.+-]*$`)
)

// Validate performs sanity checks that would otherwise surface as confusing
// runtime failures.
func (c *Config) Validate() error {
	if len(c.Upstreams) == 0 {
		return errors.New("config: at least one upstream is required")
	}
	seen := map[string]bool{}
	for i, u := range c.Upstreams {
		if err := validateUpstream(i, u); err != nil {
			return err
		}
		host := strings.ToLower(u.Host)
		if seen[host] {
			return fmt.Errorf("config: duplicate upstream host %q", u.Host)
		}
		seen[host] = true
	}
	if _, err := c.Listen.TrustedPrefixes(); err != nil {
		return err
	}
	if p := c.Listen.HealthPath; p != "" && (!strings.HasPrefix(p, "/") || strings.ContainsAny(p, "?#% ")) {
		return fmt.Errorf("config: listen.healthPath must be a plain path such as /healthz, got %q", p)
	}
	if err := c.TLS.validate(c.Listen); err != nil {
		return err
	}
	if err := c.WAF.validate(); err != nil {
		return err
	}
	if n := c.Admission.MaxConcurrent; n < 1 || n > maxConcurrentCeiling {
		return fmt.Errorf("config: admission.maxConcurrent must be 1..%d, got %d", maxConcurrentCeiling, n)
	}
	if t := c.Breaker.ErrorThreshold; t <= 0 || t > 1 {
		return fmt.Errorf("config: breaker.errorThreshold must be in (0,1], got %v", t)
	}
	switch c.Logging.Sink {
	case "disk", "stdout", "none":
	case "s3", "both":
		if c.Logging.S3.Bucket == "" {
			return fmt.Errorf("config: logging.sink=%s requires logging.s3.bucket", c.Logging.Sink)
		}
	default:
		return fmt.Errorf("config: logging.sink must be disk|s3|both|stdout|none, got %q", c.Logging.Sink)
	}
	if c.Panel.Enabled && c.Panel.User == "" {
		return errors.New("config: panel.user is required when the panel is enabled")
	}
	return nil
}

func validateUpstream(i int, u UpstreamConfig) error {
	if u.Host == "" {
		return fmt.Errorf("config: upstreams[%d].host is empty", i)
	}
	if strings.ContainsAny(u.Host, "/ \t") {
		return fmt.Errorf("config: upstream host %q must be a bare hostname, without a scheme or path", u.Host)
	}
	if _, _, err := net.SplitHostPort(u.Host); err == nil {
		return fmt.Errorf("config: upstream host %q must not include a port", u.Host)
	}
	backends := u.Backends()
	if len(backends) == 0 {
		return fmt.Errorf("config: upstream %q has no target/targets", u.Host)
	}
	for _, b := range backends {
		pu, err := url.Parse(b)
		if err != nil || pu.Host == "" || (pu.Scheme != "http" && pu.Scheme != "https") {
			return fmt.Errorf("config: upstream %q has invalid target %q (want http:// or https://)", u.Host, b)
		}
	}
	switch u.WAF {
	case "", ModeBlock, ModeDetect, ModeOff:
		return nil
	default:
		return fmt.Errorf("config: upstream %q has invalid waf mode %q", u.Host, u.WAF)
	}
}

func (t TLSConfig) validate(l ListenConfig) error {
	switch t.Mode {
	case "off":
		if t.RedirectHTTP {
			return errors.New("config: tls.redirectHttp needs tls.mode=manual or acme")
		}
		if l.HTTP == "" {
			return errors.New("config: listen.https is set but tls.mode is off, so nothing would be served")
		}
		return nil
	case "manual":
		if t.CertFile == "" || t.KeyFile == "" {
			return errors.New("config: tls.mode=manual requires certFile and keyFile")
		}
	case "acme":
		if t.ACMEDirectory != "" && !strings.HasPrefix(t.ACMEDirectory, "https://") {
			return fmt.Errorf("config: tls.acmeDirectory must be an https:// URL, got %q", t.ACMEDirectory)
		}
	default:
		return fmt.Errorf("config: tls.mode must be off|manual|acme, got %q", t.Mode)
	}
	if l.HTTPS == "" {
		return fmt.Errorf("config: tls.mode=%s requires listen.https to be set", t.Mode)
	}
	return nil
}

func (w WAFConfig) validate() error {
	switch w.Mode {
	case ModeBlock, ModeDetect, ModeOff:
	default:
		return fmt.Errorf("config: waf.mode must be block|detect|off, got %q", w.Mode)
	}
	switch w.BodyLimitAction {
	case BodyLimitReject, BodyLimitPartial:
	default:
		return fmt.Errorf("config: waf.bodyLimitAction must be reject|partial, got %q", w.BodyLimitAction)
	}
	if w.ParanoiaLevel < 1 || w.ParanoiaLevel > 4 {
		return fmt.Errorf("config: waf.paranoiaLevel must be 1..4, got %d", w.ParanoiaLevel)
	}
	if w.MaxBodyBytes >= maxBodyLimit || w.MaxResponseBodyBytes >= maxBodyLimit {
		return fmt.Errorf("config: waf body limits must be below %d bytes", maxBodyLimit)
	}
	if w.MaxBufferBytes < w.MaxBodyBytes {
		return errors.New("config: waf.maxBufferBytes must be at least waf.maxBodyBytes")
	}
	for _, ct := range w.AllowedContentTypes {
		if !mediaType.MatchString(ct) {
			return fmt.Errorf("config: waf.allowedContentTypes has invalid type %q (want lower case, without parameters)", ct)
		}
	}
	for _, m := range w.AllowedMethods {
		if !methodToken.MatchString(m) {
			return fmt.Errorf("config: waf.allowedMethods has invalid method %q", m)
		}
	}
	return nil
}

// TrustedPrefixes parses TrustedProxies, accepting both CIDRs and bare addresses.
func (l ListenConfig) TrustedPrefixes() ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(l.TrustedProxies))
	for _, s := range l.TrustedProxies {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("config: listen.trustedProxies has invalid entry %q", s)
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return out, nil
}

func (c *Config) resolveSecrets() error {
	var err error
	if c.Panel.Enabled {
		if c.Panel.password, err = resolveSecret(c.Panel.Pass); err != nil {
			return fmt.Errorf("config: panel.pass: %w", err)
		}
		if len(c.Panel.password) < MinPasswordLen {
			return fmt.Errorf("config: panel.pass must resolve to at least %d characters", MinPasswordLen)
		}
	}
	if c.Logging.S3.AccessKeyID != "" {
		if c.Logging.S3.secret, err = resolveSecret(c.Logging.S3.SecretAccessKey); err != nil {
			return fmt.Errorf("config: logging.s3.secretAccessKey: %w", err)
		}
	}
	return nil
}

// resolveSecret reads a secret from where the config points. Literal values are
// refused, so the config file never holds a credential.
func resolveSecret(ref string) (string, error) {
	kind, arg, _ := strings.Cut(ref, ":")
	switch {
	case kind == "env" && arg != "":
		v := os.Getenv(arg)
		if v == "" {
			return "", fmt.Errorf("environment variable %s is not set", arg)
		}
		return v, nil
	case kind == "file" && arg != "":
		b, err := os.ReadFile(arg)
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	default:
		return "", errors.New(`must be "env:NAME" or "file:/path", not the secret itself`)
	}
}

// Manager holds the active *Config behind an atomic pointer so readers on the
// hot path never take a lock, while reloads swap the whole document at once.
type Manager struct {
	path string
	cur  atomic.Pointer[Config]
}

func NewManager(path string, initial *Config) *Manager {
	m := &Manager{path: path}
	m.cur.Store(initial)
	return m
}

// Get returns the current config snapshot, which callers must not modify.
func (m *Manager) Get() *Config { return m.cur.Load() }

// Path returns the backing file path.
func (m *Manager) Path() string { return m.path }

// Store swaps in a config that has already been prepared.
func (m *Manager) Store(c *Config) { m.cur.Store(c) }

// EffectiveMode resolves a per-upstream mode against the global default.
func (c *Config) EffectiveMode(u UpstreamConfig) string {
	if u.WAF != "" {
		return u.WAF
	}
	return c.WAF.Mode
}
