// Package logstore provides an asynchronous event log for the data plane. Log
// never blocks: if the buffer is full the event is dropped and counted, so
// logging pressure cannot stall live traffic.
package logstore

import (
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dboudreau00/GoWAF/internal/config"
	"github.com/dboudreau00/GoWAF/internal/waf"
)

// Event is a single decision record.
type Event struct {
	Time      time.Time   `json:"time"`
	RequestID string      `json:"requestId"`
	ClientIP  string      `json:"clientIp"`
	Host      string      `json:"host"`
	Method    string      `json:"method"`
	Path      string      `json:"path"`
	Query     string      `json:"query,omitempty"` // sensitive values redacted
	UserAgent string      `json:"userAgent,omitempty"`
	Action    string      `json:"action"`
	Phase     string      `json:"phase,omitempty"`  // request|response (where the decision was made)
	RuleID    int         `json:"ruleId,omitempty"` // the rule that decided
	RuleMsg   string      `json:"ruleMsg,omitempty"`
	Rules     []waf.Match `json:"rules,omitempty"` // every rule that contributed
	Status    int         `json:"status"`
	Backend   string      `json:"backend,omitempty"`
	LatencyMs float64     `json:"latencyMs"`
	BytesIn   int64       `json:"bytesIn,omitempty"`
	BytesOut  int64       `json:"bytesOut,omitempty"`
	WAFMode   string      `json:"wafMode,omitempty"`
	Error     string      `json:"error,omitempty"`
}

// Sink consumes batches of events from the single pipeline goroutine. A sink
// must not keep evts after Write returns.
type Sink interface {
	Write(evts []Event) error
	Close() error
}

type Logger struct {
	ch      chan Event
	sinks   []Sink
	flush   time.Duration
	dropped atomic.Int64
	quit    chan struct{}
	done    chan struct{}
	once    sync.Once

	recentMu sync.Mutex
	recent   [recentSize]Event // ring of the latest block and detect decisions
	recentN  int
}

const recentSize = 25

// New builds a Logger from configuration, wiring up the requested sinks.
func New(cfg config.LoggingConfig) (*Logger, error) {
	l := &Logger{
		ch:    make(chan Event, cfg.BufferSize),
		flush: time.Duration(cfg.FlushIntervalMs) * time.Millisecond,
		quit:  make(chan struct{}),
		done:  make(chan struct{}),
	}
	if cfg.Sink == "stdout" {
		l.sinks = append(l.sinks, stdoutSink{})
	}
	if cfg.Sink == "disk" || cfg.Sink == "both" {
		d, err := newDiskSink(cfg.DiskPath, cfg.RotateMB, cfg.MaxFiles)
		if err != nil {
			return nil, err
		}
		l.sinks = append(l.sinks, d)
	}
	if cfg.Sink == "s3" || cfg.Sink == "both" {
		s, err := newS3Sink(cfg.S3, l.drop)
		if err != nil {
			return nil, err
		}
		l.sinks = append(l.sinks, s)
	}
	go l.loop()
	return l, nil
}

// Log enqueues an event without blocking.
func (l *Logger) Log(e Event) {
	if e.Action == "block" || e.Action == "detect" {
		l.recentMu.Lock()
		l.recent[l.recentN%recentSize] = e
		l.recentN++
		l.recentMu.Unlock()
	}
	select {
	case l.ch <- e:
	default:
		l.drop(1)
	}
}

// Recent returns the latest block and detect decisions, newest first.
func (l *Logger) Recent() []Event {
	l.recentMu.Lock()
	defer l.recentMu.Unlock()
	out := make([]Event, 0, recentSize)
	for i := l.recentN - 1; i >= 0 && i >= l.recentN-recentSize; i-- {
		out = append(out, l.recent[i%recentSize])
	}
	return out
}

func (l *Logger) drop(n int) { l.dropped.Add(int64(n)) }

// Dropped returns the number of events lost to buffer pressure or sink errors.
func (l *Logger) Dropped() int64 { return l.dropped.Load() }

const maxBatch = 1024

func (l *Logger) loop() {
	defer close(l.done)
	ticker := time.NewTicker(l.flush)
	defer ticker.Stop()

	batch := make([]Event, 0, maxBatch)
	var warned time.Time
	flush := func() {
		if len(batch) == 0 {
			return
		}
		for _, s := range l.sinks {
			if err := s.Write(batch); err != nil {
				l.drop(len(batch))
				// Once a minute, so a full disk is not filled further by the
				// complaints about it.
				if time.Since(warned) > time.Minute {
					warned = time.Now()
					log.Printf("logstore: events lost, %d since startup: %v", l.Dropped(), err)
				}
			}
		}
		batch = batch[:0]
	}
	add := func(e Event) {
		batch = append(batch, e)
		if len(batch) >= maxBatch {
			flush()
		}
	}

	for {
		select {
		case e := <-l.ch:
			add(e)
		case <-ticker.C:
			flush()
		case <-l.quit:
			for {
				select {
				case e := <-l.ch:
					add(e)
				default:
					flush()
					return
				}
			}
		}
	}
}

// Close stops the pipeline, flushes buffered events, and closes all sinks.
func (l *Logger) Close() error {
	var err error
	l.once.Do(func() {
		close(l.quit)
		<-l.done
		for _, s := range l.sinks {
			if cerr := s.Close(); cerr != nil && err == nil {
				err = fmt.Errorf("logstore: close: %w", cerr)
			}
		}
	})
	return err
}
