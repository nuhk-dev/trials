package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const syncInterval = 250 * time.Millisecond

// segWriter appends one-sample fragments to a hidden temporary file, which
// always holds a valid fMP4 prefix. A background goroutine fsyncs it often.
type segWriter struct {
	f        *os.File
	dir, tmp string
	start    uint64
	firstPTS uint64
	seq      uint32
	size     int64 // bytes of complete, valid content
	endRel   uint64
	frames   int
	dirty    atomic.Bool
	stop     chan struct{}
	done     chan struct{}
	hdr      []byte
}

var ensuredDirs sync.Map

func ensureDir(dir string) error {
	if _, ok := ensuredDirs.Load(dir); ok {
		if _, err := os.Stat(dir); err == nil {
			return nil
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(dir)); err != nil {
		return err
	}
	ensuredDirs.Store(dir, true)
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	d.Close()
	return err
}

func tmpName(start uint64) string {
	var r [6]byte
	_, _ = rand.Read(r[:])
	return fmt.Sprintf(".%013d-%s.part", start, hex.EncodeToString(r[:]))
}

// parseTmpName extracts the segment start from ".<start>-<rand>.part".
func parseTmpName(name string) (uint64, bool) {
	if !strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".part") {
		return 0, false
	}
	s := strings.TrimSuffix(strings.TrimPrefix(name, "."), ".part")
	i := strings.IndexByte(s, '-')
	if i <= 0 {
		return 0, false
	}
	v, err := strconv.ParseUint(s[:i], 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func segName(start, endRel uint64) string {
	return fmt.Sprintf("%013d-%d.mp4", start, endRel/90)
}

func openSegment(dir string, start, firstPTS uint64, width, height int, sps, pps []byte) (*segWriter, error) {
	if err := ensureDir(dir); err != nil {
		return nil, err
	}
	tmp := filepath.Join(dir, tmpName(start))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*segWriter, error) {
		f.Close()
		os.Remove(tmp)
		_ = syncDir(dir)
		return nil, err
	}
	head := initSegment(width, height, sps, pps)
	if _, err := f.Write(head); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := syncDir(dir); err != nil {
		return fail(err)
	}
	w := &segWriter{
		f: f, dir: dir, tmp: tmp, start: start, firstPTS: firstPTS,
		size: int64(len(head)),
		stop: make(chan struct{}), done: make(chan struct{}),
		hdr:  make([]byte, 0, fragHdrSize),
	}
	go w.syncLoop()
	return w, nil
}

func (w *segWriter) syncLoop() {
	defer close(w.done)
	t := time.NewTicker(syncInterval)
	defer t.Stop()
	for {
		select {
		case <-w.stop:
			return
		case <-t.C:
			if w.dirty.Swap(false) {
				if err := w.f.Sync(); err != nil {
					w.dirty.Store(true)
				}
			}
		}
	}
}

// writeFrame appends one frame as its own fragment. On error the file is cut
// back to its last valid length and the caller must finalize the segment.
func (w *segWriter) writeFrame(pts, dur uint64, key bool, data []byte) error {
	rel := pts - w.firstPTS
	h := appendFragHeader(w.hdr[:0], w.seq+1, rel, uint32(dur), uint32(len(data)), key)
	_, err := w.f.Write(h)
	if err == nil {
		_, err = w.f.Write(data)
	}
	if err != nil {
		_ = w.f.Truncate(w.size)
		_, _ = w.f.Seek(w.size, io.SeekStart)
		return err
	}
	w.seq++
	w.size += int64(len(h) + len(data))
	w.endRel = rel + dur
	w.frames++
	w.dirty.Store(true)
	return nil
}

// finalize makes the segment durable and gives it its name. If that cannot
// be done now, the temporary file is handed to the retry loop.
func (w *segWriter) finalize() {
	close(w.stop)
	<-w.done
	if w.frames == 0 {
		w.f.Close()
		os.Remove(w.tmp)
		_ = syncDir(w.dir)
		return
	}
	if err := w.f.Sync(); err != nil {
		log.Printf("sync %s: %v", w.tmp, err)
		w.f.Close()
		queueRetry(w.tmp)
		return
	}
	w.f.Close()
	if err := publish(w.tmp, filepath.Join(w.dir, segName(w.start, w.endRel))); err != nil {
		log.Printf("publish %s: %v", w.tmp, err)
		queueRetry(w.tmp)
	}
}

// publish gives a durable temporary file its final name without ever
// replacing an existing segment.
func publish(tmp, final string) error {
	dir := filepath.Dir(final)
	err := os.Link(tmp, final)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			log.Printf("segment %s already exists; dropping %s", final, tmp)
		} else if _, serr := os.Lstat(final); serr == nil {
			log.Printf("segment %s already exists; dropping %s", final, tmp)
		} else if errors.Is(serr, fs.ErrNotExist) {
			// Hard links unsupported: fall back to rename.
			if rerr := os.Rename(tmp, final); rerr != nil {
				return rerr
			}
			_ = syncDir(dir)
			return nil
		} else {
			return err
		}
	}
	if rerr := os.Remove(tmp); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
		_ = syncDir(dir)
		return rerr
	}
	_ = syncDir(dir)
	return nil
}
