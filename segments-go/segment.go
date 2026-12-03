package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	tickInterval = 250 * time.Millisecond // pending samples are written at least this often
	syncInterval = 750 * time.Millisecond // written data is fsynced at least this often (plus one tick)
	flushBytes   = 1 << 20                // write early when this much is pending
	pendingCap   = 3 << 20                // max bytes held in memory while writes fail
)

type sample struct {
	pts  uint64
	dur  uint32
	key  bool
	data []byte
}

// segment is one output file being built. Samples arrive with known durations,
// wait in pending, and are written as one fragment per tick.
type segment struct {
	videoDir string
	camDir   string
	start    uint64
	firstPTS uint64
	init     []byte

	pending      []sample
	pendingBytes int
	unsynced     []sample // written since the last successful fsync
	failing      bool

	f   *os.File
	tmp string
	off int64  // end of the last complete fragment
	seq uint32 // fragments written
	dec uint64 // decode time (relative) after the written samples

	synced   bool
	syncOff  int64
	syncSeq  uint32
	syncDec  uint64
	lastSync time.Time
}

func randToken() string {
	var b [6]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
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

func ensureDir(videoDir, camDir string) error {
	err := os.Mkdir(camDir, 0o755)
	if err == nil {
		syncDir(videoDir)
		return nil
	}
	if os.IsExist(err) {
		return nil
	}
	return err
}

func (s *segment) create() error {
	if err := ensureDir(s.videoDir, s.camDir); err != nil {
		return err
	}
	name := filepath.Join(s.camDir, fmt.Sprintf(".%013d-%s.tmp", s.start, randToken()))
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.WriteAt(s.init, 0); err != nil {
		f.Close()
		os.Remove(name)
		return err
	}
	s.f, s.tmp = f, name
	s.off = int64(len(s.init))
	s.seq, s.dec = 0, 0
	s.synced = false
	s.lastSync = time.Time{}
	return nil
}

// writeFragment writes all pending samples as one moof+mdat. On failure the
// file is cut back to the last complete fragment and pending is kept.
func (s *segment) writeFragment() error {
	if len(s.pending) == 0 {
		return nil
	}
	if s.f == nil {
		if err := s.create(); err != nil {
			s.failing = true
			return err
		}
	}
	hdr := fragmentHeader(s.seq+1, s.dec, s.pending)
	pos := s.off
	_, err := s.f.WriteAt(hdr, pos)
	pos += int64(len(hdr))
	for i := 0; err == nil && i < len(s.pending); i++ {
		_, err = s.f.WriteAt(s.pending[i].data, pos)
		pos += int64(len(s.pending[i].data))
	}
	if err != nil {
		s.f.Truncate(s.off)
		s.failing = true
		return err
	}
	s.off = pos
	s.seq++
	for i := range s.pending {
		s.dec += uint64(s.pending[i].dur)
	}
	s.unsynced = append(s.unsynced, s.pending...)
	s.pending = nil
	s.pendingBytes = 0
	s.failing = false
	return nil
}

// syncNow fsyncs the file (and its directory the first time). On failure
// everything after the last good fsync is cut off and queued again.
func (s *segment) syncNow(force bool) error {
	if s.f == nil {
		return nil
	}
	if !force && s.synced && s.off == s.syncOff {
		return nil
	}
	err := s.f.Sync()
	if err == nil && !s.synced {
		err = syncDir(s.camDir)
	}
	if err != nil {
		s.failing = true
		s.rollback()
		return err
	}
	s.synced = true
	s.syncOff, s.syncSeq, s.syncDec = s.off, s.seq, s.dec
	s.unsynced = nil
	s.lastSync = time.Now()
	return nil
}

func (s *segment) rollback() {
	re := make([]sample, 0, len(s.unsynced)+len(s.pending))
	re = append(re, s.unsynced...)
	re = append(re, s.pending...)
	s.unsynced = nil
	s.pending = re
	s.pendingBytes = 0
	for i := range re {
		s.pendingBytes += len(re[i].data)
	}
	if !s.synced {
		s.f.Close()
		os.Remove(s.tmp)
		s.f, s.tmp = nil, ""
		s.off, s.seq, s.dec = 0, 0, 0
		return
	}
	s.f.Truncate(s.syncOff)
	s.off, s.seq, s.dec = s.syncOff, s.syncSeq, s.syncDec
}

func (s *segment) tick(now time.Time) {
	if s.writeFragment() != nil {
		return
	}
	if s.f != nil && now.Sub(s.lastSync) >= syncInterval {
		s.syncNow(false)
	}
}

// finish writes what it can, forces it to disk and gives the file its name.
// Samples that cannot be written are dropped.
func (s *segment) finish() {
	ok := false
	for attempt := 0; attempt < 2 && !ok; attempt++ {
		s.writeFragment()
		if s.f == nil {
			break
		}
		s.f.Truncate(s.off)
		if s.syncNow(true) == nil {
			ok = true
		}
	}
	if !ok && s.f != nil && s.f.Sync() == nil {
		ok = true // rolled back to the last fsynced state, which is complete
	}
	s.pending = nil
	s.pendingBytes = 0
	s.unsynced = nil
	if s.f == nil {
		return
	}
	f := s.f
	s.f = nil
	f.Close()
	if !ok || s.seq == 0 {
		os.Remove(s.tmp)
		return
	}
	final := filepath.Join(s.camDir, fmt.Sprintf("%013d-%d.mp4", s.start, s.dec/90))
	publish(s.tmp, final, s.camDir)
}

// publish renames a complete, fsynced temp file to its segment name.
// An existing segment is never replaced.
func publish(tmp, final, dir string) bool {
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := os.Lstat(final); err == nil {
			os.Remove(tmp)
			return false
		}
		if err := os.Rename(tmp, final); err == nil {
			syncDir(dir)
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	os.Remove(tmp)
	return false
}
