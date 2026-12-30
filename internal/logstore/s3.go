package logstore

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awscfg "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/dboudreau00/GoWAF/internal/config"
)

// maxBufferedBatches bounds what is held in memory while the store is down.
const maxBufferedBatches = 20

const s3PutTimeout = 10 * time.Second

// s3Sink uploads events as gzipped NDJSON objects from its own goroutine, so a
// slow or unreachable store never holds up the other sinks.
type s3Sink struct {
	client    *s3.Client
	bucket    string
	prefix    string
	batchSize int
	drop      func(int)

	mu   sync.Mutex
	buf  []Event
	wake chan struct{}
	quit chan struct{}
	done chan struct{}
}

func newS3Sink(cfg config.S3Config, drop func(int)) (*s3Sink, error) {
	var opts []func(*awscfg.LoadOptions) error
	if cfg.Region != "" {
		opts = append(opts, awscfg.WithRegion(cfg.Region))
	}
	if cfg.AccessKeyID != "" {
		opts = append(opts, awscfg.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(cfg.AccessKeyID, cfg.Secret(), "")))
	}
	awsConf, err := awscfg.LoadDefaultConfig(context.Background(), opts...)
	if err != nil {
		return nil, fmt.Errorf("logstore/s3: load aws config: %w", err)
	}
	client := s3.NewFromConfig(awsConf, func(o *s3.Options) {
		if cfg.Endpoint != "" {
			o.BaseEndpoint = aws.String(cfg.Endpoint)
			o.UsePathStyle = true
			// Several S3-compatible stores refuse the SDK's default checksums.
			o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		}
	})

	s := &s3Sink{
		client:    client,
		bucket:    cfg.Bucket,
		prefix:    cfg.Prefix,
		batchSize: cfg.BatchSize,
		drop:      drop,
		wake:      make(chan struct{}, 1),
		quit:      make(chan struct{}),
		done:      make(chan struct{}),
	}
	go s.loop(time.Duration(cfg.FlushIntervalMs) * time.Millisecond)
	return s, nil
}

func (s *s3Sink) Write(evts []Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.buf)+len(evts) > max(maxBufferedBatches*s.batchSize, maxBatch) {
		return errors.New("logstore/s3: upload backlog is full")
	}
	s.buf = append(s.buf, evts...)
	if len(s.buf) >= s.batchSize {
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
	return nil
}

func (s *s3Sink) loop(interval time.Duration) {
	defer close(s.done)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
		case <-s.wake:
		case <-s.quit:
			if n := s.upload(); n > 0 {
				s.drop(n)
			}
			return
		}
		s.upload()
	}
}

// upload sends everything buffered as one object. On failure the events go back
// to the front of the buffer for the next attempt, and their count is returned.
func (s *s3Sink) upload() (pending int) {
	s.mu.Lock()
	batch := s.buf
	s.buf = nil
	s.mu.Unlock()
	if len(batch) == 0 {
		return 0
	}
	if err := s.put(batch); err != nil {
		log.Printf("logstore/s3: upload failed, %d events kept for retry: %v", len(batch), err)
		s.mu.Lock()
		s.buf = append(batch, s.buf...)
		s.mu.Unlock()
		return len(batch)
	}
	return 0
}

func (s *s3Sink) put(batch []Event) error {
	payload, err := gzipNDJSON(batch)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), s3PutTimeout)
	defer cancel()
	_, err = s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:          aws.String(s.bucket),
		Key:             aws.String(objectKey(s.prefix, time.Now())),
		Body:            bytes.NewReader(payload),
		ContentType:     aws.String("application/x-ndjson"),
		ContentEncoding: aws.String("gzip"),
	})
	return err
}

func objectKey(prefix string, t time.Time) string {
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	return prefix + t.UTC().Format("2006/01/02/15-04-05") + "-" + rand.Text()[:12] + ".ndjson.gz"
}

func (s *s3Sink) Close() error {
	close(s.quit)
	<-s.done
	return nil
}

func gzipNDJSON(evts []Event) ([]byte, error) {
	var lines, out bytes.Buffer
	if err := encodeLines(&lines, evts); err != nil {
		return nil, err
	}
	gz := gzip.NewWriter(&out)
	if _, err := gz.Write(lines.Bytes()); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
