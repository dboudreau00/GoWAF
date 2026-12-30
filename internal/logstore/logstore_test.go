package logstore

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dboudreau00/GoWAF/internal/config"
)

func diskConfig(t *testing.T) config.LoggingConfig {
	return config.LoggingConfig{Sink: "disk", DiskPath: filepath.Join(t.TempDir(), "logs", "events.jsonl"),
		FlushIntervalMs: 10, BufferSize: 4096}
}

func countLines(t *testing.T, paths ...string) int {
	t.Helper()
	n := 0
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		for s := bufio.NewScanner(f); s.Scan(); n++ {
			if !json.Valid(s.Bytes()) {
				t.Errorf("%s: invalid line %q", p, s.Text())
			}
		}
		f.Close()
	}
	return n
}

func TestCloseFlushesEverything(t *testing.T) {
	cfg := diskConfig(t)
	cfg.FlushIntervalMs = 60_000
	l, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for range 3000 {
		l.Log(Event{Action: "allow", Path: "/a\nb"})
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if n := countLines(t, cfg.DiskPath); n != 3000-int(l.Dropped()) || n == 0 {
		t.Errorf("wrote %d lines with %d dropped, want 3000 in all", n, l.Dropped())
	}
}

func TestLogNeverBlocks(t *testing.T) {
	l := &Logger{ch: make(chan Event, 2)} // nothing drains it
	for range 5 {
		l.Log(Event{Action: "allow"})
	}
	if l.Dropped() != 3 {
		t.Errorf("dropped = %d, want 3", l.Dropped())
	}
}

func TestRotationKeepsTheNewestFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	d, err := newDiskSink(path, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	d.rotateBytes = 1
	unrelated := path + ".backup"
	if err := os.WriteFile(unrelated, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		if err := d.Write([]Event{{Status: 200 + i}}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Errorf("a file that is not a rotated log was removed: %v", err)
	}
	rotated, _ := filepath.Glob(path + ".2*")
	if len(rotated) != 2 {
		t.Fatalf("kept %v, want 2 rotated files", rotated)
	}
	b, _ := os.ReadFile(rotated[1])
	if !strings.Contains(string(b), `"status":204`) {
		t.Errorf("the newest rotated file holds %s, want the last event", b)
	}
}

func TestDiskSinkRecovers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	d, err := newDiskSink(path, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	write := func(after string) {
		t.Helper()
		if err := d.Write([]Event{{}}); err != nil {
			t.Fatalf("after %s: %v", after, err)
		}
	}
	write("opening")
	d.f.Close()
	write("the file was closed")
	d.f.Close()
	d.f = nil // what a failed rotation leaves behind
	write("a failed rotation")
	if n := countLines(t, path); n != 3 {
		t.Errorf("%d lines, want 3", n)
	}

	// What external log rotation does, by emptying the file or by moving it.
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	write("the file was emptied")
	if n := countLines(t, path); n != 1 || d.size > 1000 {
		t.Errorf("%d lines and size %d after the file was emptied", n, d.size)
	}
	if err := os.Rename(path, path+".moved"); err != nil {
		t.Skipf("this system does not allow moving an open file: %v", err)
	}
	write("the file was moved")
	if n := countLines(t, path); n != 1 {
		t.Errorf("%d lines at the original path, want 1", n)
	}
}

func TestRecentIsNewestFirstAndOnlyMatches(t *testing.T) {
	l := &Logger{ch: make(chan Event, 200)}
	for i := range 60 {
		l.Log(Event{Action: "allow"})
		l.Log(Event{Action: "block", Status: i})
	}
	got := l.Recent()
	if len(got) != recentSize || got[0].Status != 59 || got[recentSize-1].Status != 60-recentSize {
		t.Errorf("got %d events from %d to %d", len(got), got[0].Status, got[len(got)-1].Status)
	}
}

func TestRedactQuery(t *testing.T) {
	for in, want := range map[string]string{
		"":                                 "",
		"q=shoes&page=2":                   "q=shoes&page=2",
		"token=abc&q=1":                    "token=REDACTED&q=1",
		"access_token=abc":                 "access_token=REDACTED",
		"user%5Bpassword%5D=abc":           "user%5Bpassword%5D=REDACTED",
		"PassWord=a&key=b&code=c":          "PassWord=REDACTED&key=REDACTED&code=REDACTED",
		"author=bob&keyboard=qwerty&token": "author=bob&keyboard=qwerty&token",
		"iban=DE00":                        "iban=REDACTED",
	} {
		if got := RedactQuery(in, []string{"IBAN"}); got != want {
			t.Errorf("RedactQuery(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestS3SinkRetriesAndDoesNotHoldUpTheDisk(t *testing.T) {
	var (
		down    atomic.Bool
		mu      sync.Mutex
		objects = map[string][]byte{}
	)
	down.Store(true)
	store := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusForbidden) // not retried by the SDK itself
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		objects[r.URL.Path] = b
		mu.Unlock()
	}))
	defer store.Close()

	t.Setenv("TEST_S3_SECRET", "not-a-real-secret")
	cfg := diskConfig(t)
	cfg.Sink = "both"
	cfg.S3 = config.S3Config{Bucket: "logs", Region: "us-east-1", Prefix: "waf", Endpoint: store.URL,
		AccessKeyID: "test", SecretAccessKey: "env:TEST_S3_SECRET", BatchSize: 10, FlushIntervalMs: 20}
	full := &config.Config{Upstreams: []config.UpstreamConfig{{Host: "a", Target: "http://a"}}, Logging: cfg}
	if err := full.Prepare(); err != nil {
		t.Fatal(err)
	}
	l, err := New(full.Logging)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 25 {
		l.Log(Event{Action: "allow", Status: i})
	}
	for deadline := time.Now().Add(5 * time.Second); countLines(t, cfg.DiskPath) != 25; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("disk has %d events while the store is down, want 25", countLines(t, cfg.DiskPath))
		}
	}
	down.Store(false)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	total := 0
	for path, b := range objects {
		if !strings.HasPrefix(path, "/logs/waf/") || !strings.HasSuffix(path, ".ndjson.gz") {
			t.Errorf("unexpected object key %s", path)
		}
		gz, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		lines, _ := io.ReadAll(gz)
		total += bytes.Count(lines, []byte("\n"))
	}
	if total != 25 || l.Dropped() != 0 {
		t.Errorf("uploaded %d events with %d dropped, want 25 and 0", total, l.Dropped())
	}
}

func TestS3BacklogIsBounded(t *testing.T) {
	s := &s3Sink{batchSize: 100, wake: make(chan struct{}, 1)}
	batch := make([]Event, 1000)
	if s.Write(batch) != nil || s.Write(batch) != nil {
		t.Fatal("the backlog should take 2000 events")
	}
	if s.Write(batch) == nil {
		t.Fatal("a full backlog should refuse more, so the loss is counted")
	}
}
