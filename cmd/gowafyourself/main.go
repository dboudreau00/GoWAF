// Command gowafyourself is a Web Application Firewall reverse proxy with a
// control console for operating it live.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/dboudreau00/GoWAF/internal/config"
	"github.com/dboudreau00/GoWAF/internal/panel"
	"github.com/dboudreau00/GoWAF/internal/waf"
)

// version is set at build time with -ldflags "-X main.version=1.0.0".
var version = "dev"

// drainTimeout is how long in-flight requests get to finish on shutdown. The
// systemd unit's TimeoutStopSec has to stay above it.
const drainTimeout = 20 * time.Second

func main() {
	configPath := flag.String("config", "config.json", "path to the JSON config file")
	checkOnly := flag.Bool("check", false, "validate the config and rule set, then exit")
	healthcheck := flag.Bool("healthcheck", false, "ask the running instance whether it is up, then exit")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	err := enterConfigDir(configPath)
	switch {
	case err != nil && !*showVersion:
	case *showVersion:
		fmt.Println("gowafyourself", version)
	case *checkOnly:
		err = check(*configPath)
	case *healthcheck:
		err = probe(*configPath)
	default:
		err = run(*configPath)
	}
	if err != nil {
		log.Fatalf("gowafyourself: %v", err)
	}
}

// enterConfigDir moves to the config file's folder, so that relative paths in it
// work wherever the program is started from.
func enterConfigDir(path *string) error {
	if _, err := os.Stat(*path); err != nil {
		return fmt.Errorf("config: %w", err) // names the full path, which is lost below
	}
	dir, name := filepath.Split(*path)
	if dir == "" {
		return nil
	}
	if err := os.Chdir(dir); err != nil {
		return err
	}
	*path = name
	return nil
}

// check compiles everything a start would, so a bad deploy fails early.
func check(path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	if _, err := waf.New(cfg.WAF); err != nil {
		return err
	}
	if cfg.TLS.Mode == "manual" {
		if _, err := newManualCerts(cfg.TLS); err != nil {
			return err
		}
	}
	fmt.Printf("config OK: %d upstream(s), waf=%s, rules compiled\n", len(cfg.Upstreams), cfg.WAF.Mode)
	return nil
}

// probe is the container health check. It needs no shell or curl in the image.
func probe(path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	const timeout = 3 * time.Second
	if !cfg.Panel.Enabled {
		addr := cfg.Listen.HTTP
		if addr == "" {
			addr = cfg.Listen.HTTPS
		}
		conn, err := net.DialTimeout("tcp", loopback(addr), timeout)
		if err != nil {
			return err
		}
		return conn.Close()
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get("http://" + loopback(cfg.Listen.Panel) + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unhealthy: %s", resp.Status)
	}
	return nil
}

// loopback turns a listen address into one that can be dialed locally.
func loopback(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

func run(path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	a, err := newApp(path, cfg)
	if err != nil {
		return err
	}
	defer a.logger.Close()

	servers, err := a.listen(cfg)
	if err != nil {
		return err
	}
	if a.certs != nil {
		// Only now, with our listeners bound: CertMagic opens the challenge ports
		// itself when it finds them free.
		if err := a.certs.update(cfg); err != nil {
			return fmt.Errorf("tls: %w", err)
		}
	}
	failed := make(chan error, len(servers))
	for _, s := range servers {
		go func() {
			log.Printf("gowafyourself: %s on %s", s.name, s.ln.Addr())
			if err := s.serve(); !errors.Is(err, http.ErrServerClosed) {
				failed <- fmt.Errorf("%s: %w", s.name, err)
			}
		}()
	}
	log.Printf("gowafyourself: %s started, waf=%s, %d upstream(s)", version, cfg.WAF.Mode, len(cfg.Upstreams))

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	for {
		select {
		case err := <-failed:
			return err
		case s := <-sig:
			if s == syscall.SIGHUP {
				a.reload(path)
				continue
			}
			log.Printf("gowafyourself: draining")
			shutdown(servers)
			log.Printf("gowafyourself: stopped")
			return nil
		}
	}
}

func (a *app) reload(path string) {
	next, err := config.Load(path)
	if err == nil {
		err = a.apply(next, false)
	}
	if err != nil {
		log.Printf("gowafyourself: reload refused, still running the previous config: %v", err)
		return
	}
	log.Printf("gowafyourself: config reloaded")
}

type server struct {
	name string
	http *http.Server
	ln   net.Listener
	tls  bool
}

func (s *server) serve() error {
	if s.tls {
		return s.http.ServeTLS(s.ln, "", "")
	}
	return s.http.Serve(s.ln)
}

// listen binds every configured address before any traffic is served, so a port
// conflict stops the start instead of leaving half a proxy running.
func (a *app) listen(cfg *config.Config) (servers []*server, err error) {
	defer func() {
		if err != nil {
			for _, s := range servers {
				_ = s.ln.Close()
			}
		}
	}()
	healthy := func(h http.Handler) http.Handler {
		if cfg.Listen.HealthPath == "" {
			return h
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != cfg.Listen.HealthPath {
				h.ServeHTTP(w, r)
				return
			}
			_, _ = w.Write([]byte("ok\n"))
		})
	}
	add := func(name, addr string, h http.Handler) (*server, error) {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		s := &server{name: name, ln: ln, http: &http.Server{
			Handler:           h,
			ReadHeaderTimeout: time.Duration(cfg.Timeouts.ReadHeaderMs) * time.Millisecond,
			IdleTimeout:       time.Duration(cfg.Timeouts.IdleMs) * time.Millisecond,
			MaxHeaderBytes:    32 << 10, // every header goes through the rules
		}}
		servers = append(servers, s)
		return s, nil
	}

	if cfg.Listen.HTTP != "" {
		var h http.Handler = a.dp
		if cfg.TLS.RedirectHTTP {
			h = http.HandlerFunc(a.dp.RedirectToHTTPS)
		}
		if a.certs != nil {
			h = a.certs.wrapHTTP(h)
		}
		if _, err := add("http", cfg.Listen.HTTP, healthy(h)); err != nil {
			return servers, err
		}
	}
	if a.certs != nil {
		s, err := add("https", cfg.Listen.HTTPS, healthy(a.dp))
		if err != nil {
			return servers, err
		}
		s.tls, s.http.TLSConfig = true, a.certs.tlsConfig()
	}
	if cfg.Panel.Enabled {
		if host, _, err := net.SplitHostPort(cfg.Listen.Panel); err == nil && !isLoopback(host) {
			log.Printf("gowafyourself: warning: the console listens on %s without TLS; keep it off untrusted networks", cfg.Listen.Panel)
		}
		p := panel.New(a.mgr, a.metrics, a.dp, a.admit, a.logger, func(c *config.Config) error { return a.apply(c, true) })
		if _, err := add("console", cfg.Listen.Panel, p.Handler()); err != nil {
			return servers, err
		}
	}
	return servers, nil
}

func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())
}

func shutdown(servers []*server) {
	ctx, cancel := context.WithTimeout(context.Background(), drainTimeout)
	defer cancel()
	done := make(chan struct{}, len(servers))
	for _, s := range servers {
		go func() {
			if err := s.http.Shutdown(ctx); err != nil {
				log.Printf("gowafyourself: %s: cut off after %s: %v", s.name, drainTimeout, err)
			}
			done <- struct{}{}
		}()
	}
	for range servers {
		<-done
	}
}
