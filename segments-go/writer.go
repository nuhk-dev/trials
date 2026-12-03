package main

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

const (
	tps        = 90000           // PTS ticks per second
	memCap     = 3 << 20         // bytes a stalled segment may hold in memory
	tickEvery  = 400 * time.Millisecond
	defaultDur = 3600
)

type msg struct {
	typ  byte
	a, b []byte
	key  bool
	pts  uint64
}

type frame struct {
	pts  uint64
	key  bool
	data []byte
}

type rec struct {
	pts, dur uint64
	key      bool
	data     []byte
}

// segment is one output file. While the disk refuses writes, samples wait in mem.
type segment struct {
	init      []byte
	first     uint64
	startMs   uint64
	f         *os.File
	tmp       string
	seq       uint32
	off       int64
	end       uint64 // ticks after first PTS where the last written sample ends
	samples   int
	mem       []rec
	memBytes  int
	dirty     bool
	dirSynced bool
}

type writer struct {
	camDir        string
	epoch         uint64
	width, height int
	sps, pps      []byte

	pending    *frame   // last frame received in the current timeline
	pendingSeg *segment // segment pending belongs to (nil: not recorded)
	prevDur    uint64   // duration of the frame before pending, 0 if none
	seg        *segment
}

func newWriter(h hello) *writer {
	return &writer{
		camDir: filepath.Join(videoDir, h.camera),
		epoch:  h.epoch,
		width:  h.width,
		height: h.height,
	}
}

func (w *writer) run(ch <-chan msg) {
	t := time.NewTicker(tickEvery)
	defer t.Stop()
	for {
		select {
		case m, ok := <-ch:
			if !ok {
				w.endTimeline()
				return
			}
			switch m.typ {
			case 'C':
				w.onConfig(m.a, m.b)
			case 'F':
				w.onFrame(&frame{pts: m.pts, key: m.key, data: m.a})
			}
		case <-t.C:
			w.tick()
		}
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (w *writer) onConfig(sps, pps []byte) {
	if w.sps != nil && bytesEqual(sps, w.sps) && bytesEqual(pps, w.pps) {
		return
	}
	w.endTimeline()
	w.sps, w.pps = sps, pps
}

// endTimeline writes the pending frame with the previous frame's duration and
// closes the segment.
func (w *writer) endTimeline() {
	if p := w.pending; p != nil {
		d := w.prevDur
		if d == 0 {
			d = defaultDur
		}
		w.emit(p, d)
		w.pending = nil
	}
	w.prevDur = 0
	w.closeSeg()
}

func (w *writer) emit(p *frame, d uint64) {
	if s := w.pendingSeg; s != nil && s == w.seg {
		w.addSample(s, rec{pts: p.pts, dur: d, key: p.key, data: p.data})
	}
	w.pendingSeg = nil
}

func (w *writer) onFrame(f *frame) {
	if w.sps == nil {
		return
	}
	if p := w.pending; p != nil {
		if f.pts > p.pts && f.pts-p.pts <= 5*tps {
			d := f.pts - p.pts
			w.emit(p, d)
			w.prevDur = d
			w.pending = nil
		} else {
			w.endTimeline()
		}
	}
	if s := w.seg; s != nil {
		if f.pts < s.first {
			w.closeSeg()
		} else {
			el := f.pts - s.first
			if (f.key && el >= 2*tps) || el >= 60*tps {
				w.closeSeg()
			}
		}
	}
	if w.seg == nil && f.key {
		w.openSeg(f.pts)
	}
	w.pending = f
	w.pendingSeg = w.seg
}

func (w *writer) openSeg(pts uint64) {
	s := &segment{
		first:   pts,
		startMs: w.epoch + pts/90,
		init:    buildInit(w.width, w.height, w.sps, w.pps),
	}
	w.seg = s
	w.create(s)
}

var uniqCounter atomic.Uint64

func uniq() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%x%d", b[:], uniqCounter.Add(1))
}

func segName(startMs, endTicks uint64) string {
	return fmt.Sprintf("%013d-%d.mp4", startMs, endTicks/90)
}

func syncDir(d string) error {
	f, err := os.Open(d)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func ensureDir(d string) error {
	err := os.Mkdir(d, 0o755)
	if err == nil {
		_ = syncDir(filepath.Dir(d))
		return nil
	}
	if os.IsExist(err) {
		return nil
	}
	return err
}

// create opens the temporary file and writes ftyp+moov.
func (w *writer) create(s *segment) bool {
	if s.f != nil {
		return true
	}
	if err := ensureDir(w.camDir); err != nil {
		return false
	}
	path := filepath.Join(w.camDir, fmt.Sprintf(".%013d.%s.part", s.startMs, uniq()))
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return false
	}
	if _, err := f.WriteAt(s.init, 0); err != nil {
		f.Close()
		os.Remove(path)
		return false
	}
	s.f = f
	s.tmp = path
	s.off = int64(len(s.init))
	s.dirty = true
	s.dirSynced = false
	return true
}

// writeRec appends one fragment (moof+mdat) at s.off.
func (w *writer) writeRec(s *segment, r rec) error {
	hdr := fragHeader(s.seq+1, r.pts-s.first, uint32(r.dur), uint32(len(r.data)), r.key)
	if _, err := s.f.WriteAt(hdr, s.off); err != nil {
		return err
	}
	if _, err := s.f.WriteAt(r.data, s.off+int64(len(hdr))); err != nil {
		return err
	}
	s.seq++
	s.off += int64(len(hdr) + len(r.data))
	s.samples++
	if e := r.pts - s.first + r.dur; e > s.end {
		s.end = e
	}
	s.dirty = true
	return nil
}

func (w *writer) addSample(s *segment, r rec) {
	if s.f != nil && len(s.mem) == 0 {
		if w.writeRec(s, r) == nil {
			return
		}
		_ = s.f.Truncate(s.off)
	}
	s.mem = append(s.mem, r)
	s.memBytes += len(r.data)
	if s.memBytes > memCap {
		// The disk has been refusing too long: keep what is written, drop the rest.
		s.mem = nil
		s.memBytes = 0
		if w.seg == s {
			w.seg = nil
		}
		w.finalize(s)
	}
}

// flush tries to write the samples waiting in memory.
func (w *writer) flush(s *segment) bool {
	if !w.create(s) {
		return false
	}
	for len(s.mem) > 0 {
		r := s.mem[0]
		if err := w.writeRec(s, r); err != nil {
			_ = s.f.Truncate(s.off)
			return false
		}
		s.mem[0] = rec{}
		s.mem = s.mem[1:]
		s.memBytes -= len(r.data)
	}
	s.mem = nil
	s.memBytes = 0
	return true
}

func (w *writer) tick() {
	s := w.seg
	if s == nil {
		return
	}
	if s.f == nil || len(s.mem) > 0 {
		w.flush(s)
	}
	if s.f != nil && s.dirty {
		if s.f.Sync() == nil {
			s.dirty = false
			if !s.dirSynced && syncDir(w.camDir) == nil {
				s.dirSynced = true
			}
		}
	}
}

func (w *writer) closeSeg() {
	s := w.seg
	if s == nil {
		return
	}
	w.seg = nil
	if s.f == nil || len(s.mem) > 0 {
		w.flush(s)
	}
	s.mem = nil
	s.memBytes = 0
	w.finalize(s)
}

// finalize makes the written part of s durable and gives it its name.
func (w *writer) finalize(s *segment) {
	f := s.f
	if f == nil {
		return
	}
	s.f = nil
	if s.samples == 0 {
		f.Close()
		os.Remove(s.tmp)
		return
	}
	if f.Truncate(s.off) != nil || f.Sync() != nil {
		f.Close()
		queueRecover(s.tmp)
		return
	}
	f.Close()
	if publish(s.tmp, filepath.Join(w.camDir, segName(s.startMs, s.end))) != nil {
		queueRecover(s.tmp)
	}
}
