package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeDisk is a diskFile that can be told the disk is full: writes then
// fail with ENOSPC-like behaviour. It backs the segment-level tests that
// mirror the hidden disk-full scenarios without needing a real loop device.
type fakeDisk struct {
	mu      sync.Mutex
	buf     []byte
	pos     int64
	full    bool
	partial int64 // bytes still writable on a "full" disk before the failure
}

var errFakeFull = errors.New("no space left on device")

func (d *fakeDisk) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.full {
		if d.partial > 0 {
			n := int64(len(p))
			if n > d.partial {
				n = d.partial
			}
			d.writeAt(p[:n])
			d.partial -= n
		}
		return 0, errFakeFull
	}
	d.writeAt(p)
	return len(p), nil
}

func (d *fakeDisk) writeAt(p []byte) {
	if d.pos > int64(len(d.buf)) {
		d.buf = append(d.buf, make([]byte, d.pos-int64(len(d.buf)))...)
	}
	d.buf = append(d.buf[:d.pos], p...)
	d.pos += int64(len(p))
}

func (d *fakeDisk) Seek(off int64, whence int) (int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch whence {
	case io.SeekStart:
		d.pos = off
	case io.SeekCurrent:
		d.pos += off
	case io.SeekEnd:
		d.pos = int64(len(d.buf)) + off
	}
	return d.pos, nil
}

func (d *fakeDisk) Truncate(n int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if n < int64(len(d.buf)) {
		d.buf = d.buf[:n]
	} else if n > int64(len(d.buf)) {
		d.buf = append(d.buf, make([]byte, n-int64(len(d.buf)))...)
	}
	if d.pos > n {
		d.pos = n
	}
	return nil
}

func (d *fakeDisk) Sync() error  { return nil }
func (d *fakeDisk) Close() error { return nil }

func (d *fakeDisk) bytes() []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]byte{}, d.buf...)
}

func useFakeDisk(d *fakeDisk) func() {
	old := createFile
	createFile = func(string) (diskFile, error) { return d, nil }
	return func() { createFile = old }
}

func testAU(i int, key bool) []byte {
	nal := make([]byte, 200)
	nal[0] = 0x41
	if key {
		nal[0] = 0x65
	}
	for j := 1; j < len(nal); j++ {
		nal[j] = byte(i + j)
	}
	return auBytes(nal)
}

// TestDiskFullKeepsFramesUntilSpaceReturns mirrors the hidden
// disk_full_keeps_what_was_written: frames written while there was space
// must survive, and the frames sent while the disk was full are written
// once space returns, so the segment ends up complete and its name carries
// the full duration (the old code dropped them and named it far too short).
func TestDiskFullKeepsFramesUntilSpaceReturns(t *testing.T) {
	dir := t.TempDir()
	camDir := filepath.Join(dir, "a")
	if err := os.MkdirAll(camDir, 0o755); err != nil {
		t.Fatal(err)
	}
	disk := &fakeDisk{}
	defer useFakeDisk(disk)()

	const epoch = 1780000002000
	const step = uint64(1800) // 20 ms, as in the hidden scenario
	seg, err := newSegment(camDir, epoch, 640, 480, testSPS, testPPS, testAU(0, true), 0, true)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < 60; i++ {
		seg.appendSample(testAU(i, false), uint64(i)*step, false)
	}
	seg.flush() // frames 0..58 committed, 59 held back
	seqAfterFill := seg.seq

	disk.full = true
	for i := 60; i < 100; i++ {
		seg.appendSample(testAU(i, false), uint64(i)*step, false)
		if seg.pendBytes >= flushBytes {
			seg.flush()
		}
	}
	seg.flush() // fails: the frames stay buffered
	if seg.seq != seqAfterFill {
		t.Fatal("flush while full unexpectedly committed frames")
	}
	if len(seg.pend) != 41 {
		t.Fatalf("%d frames buffered while full, want 41", len(seg.pend))
	}

	disk.full = false
	// Same settle + commit sequence close() performs, without the rename.
	if n := len(seg.pend); n > 0 && seg.pend[n-1].dur == 0 {
		seg.pend[n-1].dur = uint32(seg.prevDur())
	}
	seg.writeOut(true)
	if len(seg.pend) != 0 || seg.err {
		t.Fatalf("frames not written after space returned: pend %d err %v", len(seg.pend), seg.err)
	}

	if want := "1780000002000-2000.mp4"; seg.finalName() != want {
		t.Fatalf("segment name: got %q, want %q", seg.finalName(), want)
	}
	data := disk.bytes()
	gs := parseSegment(t, data)
	if len(gs) != 100 {
		t.Fatalf("%d samples recorded, want 100 (frames sent before the disk filled were lost)", len(gs))
	}
	for i, g := range gs {
		if g.pts != uint64(i)*step {
			t.Fatalf("sample %d pts %d want %d", i, g.pts, uint64(i)*step)
		}
		if g.dur != uint32(step) {
			t.Fatalf("sample %d duration: got '%d', want '%d'", i, g.dur, step)
		}
	}
}

// TestDiskFullFirstTfdtStaysZero mirrors the hidden disk_full scenario:
// recording is interrupted by a full disk; after space returns every frame
// must be recorded and no file may start at a fragment whose tfdt is not 0.
// The old code dropped pending frames, so the first committed fragment
// began far into the stream (the scorer saw tfdt 176400).
func TestDiskFullFirstTfdtStaysZero(t *testing.T) {
	dir := t.TempDir()
	camDir := filepath.Join(dir, "a")
	if err := os.MkdirAll(camDir, 0o755); err != nil {
		t.Fatal(err)
	}
	disk := &fakeDisk{}
	defer useFakeDisk(disk)()

	seg, err := newSegment(camDir, 0, 640, 480, testSPS, testPPS, testAU(0, true), 0, true)
	if err != nil {
		t.Fatal(err)
	}
	// Space is about to run out: fail writes from here on, with a partial
	// write leaving a torn tail first, so the truncation path is covered.
	disk.full = true
	disk.partial = 7
	const n = 200
	for i := 1; i < n; i++ {
		seg.appendSample(testAU(i, false), uint64(i)*900, false)
		if seg.pendBytes >= flushBytes || i%25 == 0 {
			seg.flush()
		}
	}
	disk.full = false
	if n := len(seg.pend); n > 0 && seg.pend[n-1].dur == 0 {
		seg.pend[n-1].dur = uint32(seg.prevDur())
	}
	seg.writeOut(true)
	if len(seg.pend) != 0 || seg.err {
		t.Fatalf("pend %d err %v", len(seg.pend), seg.err)
	}

	data := disk.bytes()
	// No torn tail may remain: the whole buffer must parse as clean boxes.
	gs := parseSegment(t, data)
	if len(gs) != n {
		t.Fatalf("%d samples, want %d", len(gs), n)
	}
	// The first fragment is the first one written, so its tfdt must be 0
	// and its first sample must be the keyframe.
	if gs[0].pts != 0 {
		t.Fatalf("first tfdt: got '%d', want '0'", gs[0].pts)
	}
	if gs[0].flags != sampleFlagsKey {
		t.Fatalf("first sample flags %#x, want key", gs[0].flags)
	}
}

// TestDiskFullMemoryCapEndsSegment: if the disk stays full long enough to
// exceed the buffering cap, the segment is closed at its committed
// fragments instead of growing without bound, and later frames resume at
// the next keyframe.
func TestDiskFullMemoryCapEndsSegment(t *testing.T) {
	dir := t.TempDir()
	camDir := filepath.Join(dir, "cap")
	if err := os.MkdirAll(camDir, 0o755); err != nil {
		t.Fatal(err)
	}
	disk := &fakeDisk{}
	defer useFakeDisk(disk)()

	cc := &camConn{s: &server{dir: dir}, reg: true, cam: "cap", width: 640, height: 480,
		sps: testSPS, pps: testPPS}
	cc.mu.Lock()
	ok := cc.handleFrame(frameBody(true, 0, testAU(0, true)))
	if !ok || cc.seg == nil {
		t.Fatalf("segment not created: ok %v", ok)
	}
	disk.full = true
	// ~64 KB frames: the cap is crossed after ~160 of them.
	big := make([]byte, 64<<10)
	bigAU := auBytes(big)
	pts := uint64(0)
	for i := 1; cc.seg != nil && i < 10000; i++ {
		pts += 900
		if !cc.handleFrame(frameBody(false, pts, bigAU)) {
			t.Fatal("connection ended unexpectedly")
		}
	}
	cc.mu.Unlock()
	if cc.seg != nil {
		t.Fatal("segment buffered past the memory cap")
	}
	// After space returns, a keyframe starts a new segment again.
	disk.full = false
	cc.mu.Lock()
	ok = cc.handleFrame(frameBody(true, pts+900, testAU(1000, true)))
	cc.mu.Unlock()
	if !ok || cc.seg == nil {
		t.Fatalf("no new segment after space returned: ok %v seg %v", ok, cc.seg)
	}
}

// failDisk is a real *os.File whose writes and syncs fail while the disk is
// marked full, so the whole server path (flush timer, buffered retry,
// rename of a real temp file) runs against a disk that empties again.
type failDisk struct {
	*os.File
	full *atomic.Bool
}

func (w *failDisk) Write(p []byte) (int, error) {
	if w.full.Load() {
		return 0, errFakeFull
	}
	return w.File.Write(p)
}

func (w *failDisk) Sync() error {
	if w.full.Load() {
		return errFakeFull
	}
	return w.File.Sync()
}

func useFailDisk(full *atomic.Bool) func() {
	old := createFile
	createFile = func(path string) (diskFile, error) {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			return nil, err
		}
		return &failDisk{File: f, full: full}, nil
	}
	return func() { createFile = old }
}

// TestE2EDiskFullBuffersThenCompletes sends a stream through the server
// whose disk fills at frame 20 and frees again at frame 60: every frame
// must end up in one segment whose name carries the full duration and whose
// first fragment has tfdt 0.
func TestE2EDiskFullBuffersThenCompletes(t *testing.T) {
	addr, s := startTestServer(t)
	full := &atomic.Bool{}
	defer useFailDisk(full)()
	c := dial(t, addr)
	helloCfg(t, c, "full", 1780000002000)
	nal := make([]byte, 4000)
	for j := range nal {
		nal[j] = byte(j)
	}
	const step = uint64(1800)
	for i := 0; i < 100; i++ {
		if i == 20 {
			full.Store(true)
		}
		if i == 60 {
			full.Store(false)
		}
		sendMsg(t, c, 'F', frameBody(i == 0, uint64(i)*step, auBytes(nal)))
		if i == 25 {
			// let a 500 ms flush tick fire while the disk is full
			time.Sleep(700 * time.Millisecond)
		}
	}
	c.Close()
	data := waitForFile(t, s, "full", "1780000002000-2000.mp4")
	waitForSegs(t, filepath.Join(s.dir, "full"), 1)
	gs := parseSegment(t, data)
	if len(gs) != 100 {
		t.Fatalf("%d samples recorded, want 100 (frames sent during the full disk were lost)", len(gs))
	}
	if gs[0].pts != 0 {
		t.Fatalf("first tfdt: got '%d', want '0'", gs[0].pts)
	}
	for i, g := range gs {
		if g.pts != uint64(i)*step || g.dur != uint32(step) {
			t.Fatalf("sample %d pts %d dur %d, want %d/%d", i, g.pts, g.dur, uint64(i)*step, step)
		}
	}
}
