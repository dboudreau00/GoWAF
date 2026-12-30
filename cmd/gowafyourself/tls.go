package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/caddyserver/certmagic"

	"github.com/dboudreau00/GoWAF/internal/config"
)

// certSource supplies certificates to the HTTPS listener.
type certSource interface {
	tlsConfig() *tls.Config
	// update follows a config change.
	update(*config.Config) error
	// wrapHTTP lets the source answer requests on the plaintext listener.
	wrapHTTP(http.Handler) http.Handler
}

func newCertSource(cfg *config.Config) (certSource, error) {
	switch cfg.TLS.Mode {
	case "manual":
		return newManualCerts(cfg.TLS)
	case "acme":
		return newACMECerts(cfg), nil
	default:
		return nil, nil
	}
}

// manualCerts serves a certificate from disk and re-reads it on reload, so a
// renewal needs a SIGHUP and not a restart.
type manualCerts struct {
	cert atomic.Pointer[tls.Certificate]
}

func newManualCerts(t config.TLSConfig) (*manualCerts, error) {
	m := &manualCerts{}
	return m, m.load(t)
}

func (m *manualCerts) load(t config.TLSConfig) error {
	cert, err := tls.LoadX509KeyPair(t.CertFile, t.KeyFile)
	if err != nil {
		return err
	}
	m.cert.Store(&cert)
	return nil
}

func (m *manualCerts) update(c *config.Config) error {
	if c.TLS.Mode != "manual" {
		return nil
	}
	return m.load(c.TLS)
}

func (m *manualCerts) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return m.cert.Load(), nil
		},
	}
}

func (m *manualCerts) wrapHTTP(h http.Handler) http.Handler { return h }

// acmeCerts obtains and renews one certificate per upstream host.
type acmeCerts struct {
	magic  *certmagic.Config
	issuer *certmagic.ACMEIssuer

	mu      sync.Mutex
	managed map[string]bool
}

func newACMECerts(cfg *config.Config) *acmeCerts {
	certmagic.Default.Storage = &certmagic.FileStorage{Path: cfg.TLS.ACMECacheDir}
	magic := certmagic.NewDefault()

	ca := certmagic.LetsEncryptProductionCA
	if cfg.TLS.ACMEStaging {
		ca = certmagic.LetsEncryptStagingCA
	}
	if cfg.TLS.ACMEDirectory != "" {
		ca = cfg.TLS.ACMEDirectory
	}
	// The ports tell CertMagic that our own listeners answer the challenges,
	// which matters when 80 and 443 are mapped to other ports.
	issuer := certmagic.NewACMEIssuer(magic, certmagic.ACMEIssuer{
		CA:                   ca,
		Email:                cfg.TLS.ACMEEmail,
		Agreed:               true,
		AltHTTPPort:          portOf(cfg.Listen.HTTP),
		AltTLSALPNPort:       portOf(cfg.Listen.HTTPS),
		DisableHTTPChallenge: cfg.Listen.HTTP == "",
	})
	magic.Issuers = []certmagic.Issuer{issuer}
	return &acmeCerts{magic: magic, issuer: issuer, managed: map[string]bool{}}
}

// update starts managing certificates for hosts it has not seen. It works in the
// background: one host with missing DNS must not hold up the others.
func (a *acmeCerts) update(c *config.Config) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	var added []string
	for _, u := range c.Upstreams {
		if host := strings.ToLower(u.Host); !a.managed[host] {
			added = append(added, host)
		}
	}
	if len(added) == 0 {
		return nil
	}
	if err := a.magic.ManageAsync(context.Background(), added); err != nil {
		return err
	}
	for _, host := range added {
		a.managed[host] = true
	}
	return nil
}

func (a *acmeCerts) tlsConfig() *tls.Config {
	c := a.magic.TLSConfig()
	c.MinVersion = tls.VersionTLS12
	c.NextProtos = append([]string{"h2", "http/1.1"}, c.NextProtos...)
	return c
}

func (a *acmeCerts) wrapHTTP(h http.Handler) http.Handler { return a.issuer.HTTPChallengeHandler(h) }

func portOf(addr string) int {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(port)
	return n
}
