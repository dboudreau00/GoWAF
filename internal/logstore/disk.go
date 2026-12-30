package logstore

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// diskSink appends events as JSON lines and rotates the file once it exceeds
// rotateBytes (0 disables rotation), keeping the newest maxFiles rotated files.
type diskSink struct {
	path        string
	rotateBytes int64
	maxFiles    int
	f           *os.File // nil after a failed rotation, reopened on the next write
	size        int64
	buf         bytes.Buffer
}

func newDiskSink(path string, rotateMB, maxFiles int) (*diskSink, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("logstore/disk: %w", err)
	}
	d := &diskSink{path: path, rotateBytes: int64(rotateMB) << 20, maxFiles: maxFiles}
	if err := d.open(); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *diskSink) open() error {
	f, err := os.OpenFile(d.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("logstore/disk: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("logstore/disk: %w", err)
	}
	d.f, d.size = f, info.Size()
	return nil
}

func (d *diskSink) Write(evts []Event) error {
	if err := d.follow(); err != nil {
		return err
	}
	d.buf.Reset()
	if err := encodeLines(&d.buf, evts); err != nil {
		return err
	}
	if _, err := d.f.Write(d.buf.Bytes()); err != nil {
		// On a full disk part of a line may have made it. Without this the next
		// record would be glued to it.
		_ = d.f.Truncate(d.size)
		return fmt.Errorf("logstore/disk: %w", err)
	}
	d.size += int64(d.buf.Len())
	if d.rotateBytes > 0 && d.size >= d.rotateBytes {
		// The events are already on disk, so a failed rotation loses nothing.
		if err := d.rotate(); err != nil {
			log.Printf("logstore/disk: rotate: %v", err)
		}
	}
	return nil
}

// follow makes sure the open file is the one at path. Another tool may have
// deleted, moved or emptied it, and writes would go nowhere anyone looks.
func (d *diskSink) follow() error {
	if d.f != nil {
		have, err := d.f.Stat()
		if want, werr := os.Stat(d.path); err == nil && werr == nil && os.SameFile(have, want) {
			d.size = want.Size()
			return nil
		}
		_ = d.f.Close()
		d.f = nil
	}
	return d.open()
}

const rotatedStamp = "20060102-150405.000000000"

func (d *diskSink) rotate() error {
	err := d.f.Close()
	d.f = nil
	if err != nil {
		return err
	}
	if err := os.Rename(d.path, d.path+"."+time.Now().UTC().Format(rotatedStamp)); err != nil {
		return err
	}
	if err := d.open(); err != nil {
		return err
	}
	return d.prune()
}

func (d *diskSink) prune() error {
	if d.maxFiles <= 0 {
		return nil
	}
	dir := filepath.Dir(d.path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var rotated []string
	for _, e := range entries {
		stamp, ok := strings.CutPrefix(e.Name(), filepath.Base(d.path)+".")
		if !ok {
			continue
		}
		if _, err := time.Parse(rotatedStamp, stamp); err == nil {
			rotated = append(rotated, e.Name())
		}
	}
	slices.Sort(rotated)
	for len(rotated) > d.maxFiles {
		if err := os.Remove(filepath.Join(dir, rotated[0])); err != nil {
			return err
		}
		rotated = rotated[1:]
	}
	return nil
}

func (d *diskSink) Close() error {
	if d.f == nil {
		return nil
	}
	return d.f.Close()
}

// stdoutSink writes events as JSON lines to stdout, for container logging.
type stdoutSink struct{}

func (stdoutSink) Write(evts []Event) error {
	var buf bytes.Buffer
	if err := encodeLines(&buf, evts); err != nil {
		return err
	}
	_, err := os.Stdout.Write(buf.Bytes())
	return err
}

func (stdoutSink) Close() error { return nil }

func encodeLines(buf *bytes.Buffer, evts []Event) error {
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	for i := range evts {
		if err := enc.Encode(&evts[i]); err != nil {
			return fmt.Errorf("logstore: encode: %w", err)
		}
	}
	return nil
}
