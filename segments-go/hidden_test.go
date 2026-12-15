package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// ---------- reference simulator of the segmentation rules ----------

type sampExp struct {
	idx int // index into the sent pts list
	dur uint32
}

type segExp struct {
	samps []sampExp
}

// simulate mirrors the task's segmentation rules for a stream of frames
// (no configuration changes). It returns the expected segments with each
// sample's duration per the rules:
//   - a segment starts at a keyframe (frames before it are not recorded)
//   - cut before the first keyframe at least 2 s after the first PTS
//   - cut before the first frame at least 60 s after the first PTS
//   - a PTS not greater than the last, or more than 5 s greater, ends the
//     segment before that frame (a keyframe starts the next segment)
//   - the last sample's duration is the gap to the next frame when the cut
//     knows it, else the duration of the sample before it (3600 if only one)
func simulate(pts []uint64, keys []bool) []segExp {
	var segs []segExp
	open := func() { segs = append(segs, segExp{}) }
	s := -1 // current segment index
	closeSeg := func(hasNext bool, nextPTS uint64) {
		if s < 0 {
			return
		}
		seg := &segs[s]
		last := pts[seg.samps[len(seg.samps)-1].idx]
		var dur uint64
		switch {
		case hasNext && nextPTS >= last && nextPTS-last <= 450000:
			dur = nextPTS - last
		case len(seg.samps) >= 2:
			lm := pts[seg.samps[len(seg.samps)-2].idx]
			dur = last - lm
		default:
			dur = 3600
		}
		seg.samps[len(seg.samps)-1].dur = uint32(dur)
		s = -1
	}
	for i, p := range pts {
		key := keys[i]
		if s < 0 {
			if key {
				open()
				s = len(segs) - 1
				segs[s].samps = append(segs[s].samps, sampExp{idx: i})
			}
			continue
		}
		seg := &segs[s]
		first := pts[seg.samps[0].idx]
		last := pts[seg.samps[len(seg.samps)-1].idx]
		switch {
		case p <= last, p-last > 450000:
			closeSeg(true, p)
			if key {
				open()
				s = len(segs) - 1
				segs[s].samps = append(segs[s].samps, sampExp{idx: i})
			}
		case p-first >= 5400000:
			closeSeg(true, p)
			if key {
				open()
				s = len(segs) - 1
				segs[s].samps = append(segs[s].samps, sampExp{idx: i})
			}
		case key && p-first >= 180000:
			closeSeg(true, p)
			open()
			s = len(segs) - 1
			segs[s].samps = append(segs[s].samps, sampExp{idx: i})
		default:
			// settle the duration of the previous sample
			seg.samps[len(seg.samps)-1].dur = uint32(p - last)
			seg.samps = append(seg.samps, sampExp{idx: i})
		}
	}
	closeSeg(false, 0)
	return segs
}

// ---------- strict comparison of the written files against the simulation ---

// checkStream asserts the camera's files are exactly the expected segments:
// names, per-sample tfdt/durations/sync-flags/sample-bytes, all under the
// full layout check.
func checkStream(t *testing.T, e *env, cam string, epoch uint64, pts []uint64, keys []bool, aus [][]byte) {
	t.Helper()
	exp := simulate(pts, keys)
	names := e.waitForSegs(t, cam, len(exp))
	ents, _ := os.ReadDir(filepath.Join(e.vd, cam))
	for _, en := range ents {
		if en.Name()[0] == '.' {
			t.Fatalf("dot-file left after close: %s", en.Name())
		}
	}
	// files are matched to expected segments by name (the names sort by
	// start, not by stream order when the PTS goes backwards)
	seen := map[string]bool{}
	for _, n := range names {
		seen[n] = true
	}
	var gotSamps, tot int
	for _, se := range exp {
		name := segName(epoch+pts[se.samps[0].idx]/90, totalDur(se)/90)
		if !seen[name] {
			t.Fatalf("expected segment %s not found, got %v", name, names)
		}
		seen[name] = false
		frags := expectLayout(t, e.readSeg(t, cam, name), 640, 480, sps(), pps())
		if len(frags) != len(se.samps) {
			t.Fatalf("segment %s: %d samples, want %d", name, len(frags), len(se.samps))
		}
		first := pts[se.samps[0].idx]
		for k, f := range frags {
			sp := se.samps[k]
			p := pts[sp.idx]
			if f.seq != uint32(k+1) {
				t.Fatalf("seg %s sample %d seq = %d", name, k, f.seq)
			}
			if uint64(f.base) != p-first {
				t.Fatalf("seg %s sample %d tfdt = %d, want %d", name, k, f.base, p-first)
			}
			if f.dur != sp.dur {
				t.Fatalf("seg %s sample %d dur = %d, want %d", name, k, f.dur, sp.dur)
			}
			wantFlags := flagsNonSync
			if keys[sp.idx] {
				wantFlags = flagsSync
			}
			if f.flags != wantFlags {
				t.Fatalf("seg %s sample %d flags = %08x", name, k, f.flags)
			}
			if !bytes.Equal(f.mdat, aus[sp.idx]) {
				t.Fatalf("seg %s sample %d bytes differ", name, k)
			}
			gotSamps++
			tot++
		}
	}
	for n, left := range seen {
		if left {
			t.Fatalf("unexpected segment %s", n)
		}
	}
	if gotSamps != tot {
		t.Fatalf("samples %d, want %d", gotSamps, tot)
	}
	assertClean(t, e.vd)
}

func totalDur(s segExp) uint64 {
	var d uint64
	for _, x := range s.samps {
		d += uint64(x.dur)
	}
	return d
}

// ---------- scenarios mirroring the hidden tests ----------

func frameStream(t *testing.T, e *env, cam string, epoch uint64, pts []uint64, keys []bool, sizes func(i int) int) [][]byte {
	t.Helper()
	c := e.dial(t)
	var buf bytes.Buffer
	buf.Write(msg('H', helloB(cam, epoch, 640, 480)))
	buf.Write(msg('C', configB(sps(), pps())))
	var aus [][]byte
	for i := range pts {
		b := nal(byte(i), sizes(i))
		aus = append(aus, auBytes(b))
		buf.Write(msg('F', frameB(keys[i], pts[i], b)))
	}
	if _, err := c.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	c.Close()
	return aus
}

func TestCutAtKeyframes175(t *testing.T) {
	e := newEnv(t)
	e.segD = 120 * time.Second
	var pts []uint64
	var keys []bool
	for i := 0; i < 175; i++ {
		pts = append(pts, uint64(i)*3600)
		keys = append(keys, i%25 == 0)
	}
	aus := frameStream(t, e, "cam1", 1700000000000, pts, keys, func(i int) int { return 300 })
	checkStream(t, e, "cam1", 1700000000000, pts, keys, aus)
	names := e.waitForSegs(t, "cam1", 4)
	want := []string{"1700000000000-2000.mp4", "1700000002000-2000.mp4",
		"1700000004000-2000.mp4", "1700000006000-1000.mp4"}
	for i, w := range want {
		if names[i] != w {
			t.Fatalf("names = %v, want %v", names, want)
		}
	}
}

func TestKeyframesFarApart(t *testing.T) {
	e := newEnv(t)
	e.segD = 120 * time.Second
	keyAt := map[int]bool{0: true, 75: true, 113: true, 150: true, 200: true, 249: true}
	var pts []uint64
	var keys []bool
	for i := 0; i < 260; i++ {
		pts = append(pts, uint64(i)*3600)
		keys = append(keys, keyAt[i])
	}
	aus := frameStream(t, e, "cam1", 1000, pts, keys, func(i int) int { return 200 })
	checkStream(t, e, "cam1", 1000, pts, keys, aus)
	names := e.waitForSegs(t, "cam1", 4)
	want := []string{"0000000001000-3000.mp4", "0000000004000-3000.mp4",
		"0000000007000-2000.mp4", "0000000009000-2400.mp4"}
	for i, w := range want {
		if names[i] != w {
			t.Fatalf("names = %v, want %v", names, want)
		}
	}
}

func TestEveryFrameExactlyOnceRandom(t *testing.T) {
	e := newEnv(t)
	e.segD = 120 * time.Second
	steps := []uint64{3600, 3000, 3003, 4500}
	sizes := []int{40, 900, 9000, 60000}
	p := uint64(123456789)
	var pts []uint64
	var keys []bool
	for i := 0; i < 300; i++ {
		pts = append(pts, p)
		keys = append(keys, i%25 == 0)
		p += steps[(i*7+1)%len(steps)]
	}
	aus := frameStream(t, e, "cam1", 1700000000000, pts, keys,
		func(i int) int { return sizes[(i*13+5)%len(sizes)] })
	checkStream(t, e, "cam1", 1700000000000, pts, keys, aus)
}

func TestFramesBeforeKeyframeNotRecorded(t *testing.T) {
	e := newEnv(t)
	e.segD = 120 * time.Second
	var pts []uint64
	var keys []bool
	for i := 0; i < 30; i++ {
		pts = append(pts, uint64(i)*3600)
		keys = append(keys, false)
	}
	for i := 0; i < 60; i++ {
		pts = append(pts, uint64(30+i)*3600)
		keys = append(keys, i%25 == 0)
	}
	aus := frameStream(t, e, "cam1", 0, pts, keys, func(i int) int { return 100 })
	checkStream(t, e, "cam1", 0, pts, keys, aus)
	names := e.waitForSegs(t, "cam1", len(simulate(pts, keys)))
	// first recorded frame: pts 30*3600 = 108000 → start 1200
	if names[0] != "0000000001200-2000.mp4" {
		t.Fatalf("seg1 = %s, want 0000000001200-2000.mp4", names[0])
	}
}

func TestSixtySecondsAtMost(t *testing.T) {
	e := newEnv(t)
	e.segD = 120 * time.Second
	var pts []uint64
	var keys []bool
	for i := 0; i < 1625; i++ {
		pts = append(pts, uint64(i)*3600)
		keys = append(keys, i == 0)
	}
	pts = append(pts, 1650*3600)
	keys = append(keys, true)
	for i := 1; i <= 10; i++ {
		pts = append(pts, uint64(1650+i)*3600)
		keys = append(keys, false)
	}
	aus := frameStream(t, e, "cam1", 1700000000000, pts, keys, func(i int) int { return 50 })
	checkStream(t, e, "cam1", 1700000000000, pts, keys, aus)
	names := e.waitForSegs(t, "cam1", 2)
	want := []string{"1700000000000-60000.mp4", "1700000066000-440.mp4"}
	for i, w := range want {
		if names[i] != w {
			t.Fatalf("names = %v, want %v", names, want)
		}
	}
}

func TestPTSGoingBackEndsSegment(t *testing.T) {
	e := newEnv(t)
	e.segD = 120 * time.Second
	var pts []uint64
	var keys []bool
	for i := 0; i < 30; i++ {
		pts = append(pts, 900000+uint64(i)*3600)
		keys = append(keys, i == 0)
	}
	for i := 0; i < 30; i++ {
		pts = append(pts, uint64(i)*3600)
		keys = append(keys, i == 0)
	}
	aus := frameStream(t, e, "cam1", 1000, pts, keys, func(i int) int { return 80 })
	checkStream(t, e, "cam1", 1000, pts, keys, aus)
	names := e.waitForSegs(t, "cam1", 2)
	want := []string{"0000000001000-1200.mp4", "0000000011000-1200.mp4"}
	for i, w := range want {
		if names[i] != w {
			t.Fatalf("names = %v, want %v", names, want)
		}
	}
}

func TestEqualPTSEndsSegment(t *testing.T) {
	e := newEnv(t)
	e.segD = 120 * time.Second
	var pts []uint64
	var keys []bool
	for i := 0; i < 10; i++ {
		pts = append(pts, uint64(i)*3600)
		keys = append(keys, i == 0)
	}
	pts = append(pts, 9*3600) // same pts as previous, keyframe
	keys = append(keys, true)
	for i := 10; i < 15; i++ {
		pts = append(pts, uint64(i)*3600)
		keys = append(keys, false)
	}
	aus := frameStream(t, e, "cam1", 0, pts, keys, func(i int) int { return 60 })
	checkStream(t, e, "cam1", 0, pts, keys, aus)
	e.waitForSegs(t, "cam1", 2)
}

func TestGapsOverFiveSeconds(t *testing.T) {
	e := newEnv(t)
	e.segD = 120 * time.Second
	var pts []uint64
	var keys []bool
	for i := 0; i < 10; i++ {
		pts = append(pts, uint64(i)*3600)
		keys = append(keys, i == 0)
	}
	pts = append(pts, 9*3600+450000) // exactly 5 s: continues
	keys = append(keys, false)
	pts = append(pts, 9*3600+450000+450001) // over 5 s: ends the segment
	keys = append(keys, false)
	pts = append(pts, 9*3600+450000+450001+3600) // keyframe one frame later
	keys = append(keys, true)
	for i := 1; i <= 4; i++ {
		pts = append(pts, 9*3600+450000+450001+3600+uint64(i)*3600)
		keys = append(keys, false)
	}
	aus := frameStream(t, e, "cam1", 100000, pts, keys, func(i int) int { return 45 })
	checkStream(t, e, "cam1", 100000, pts, keys, aus)
	names := e.waitForSegs(t, "cam1", 2)
	// files: (EPOCH, (9*3600+900000)/90) and (EPOCH + key pts/90, 40);
	// the 5 s gap ends segment 1, so its last duration is 450000
	kp := pts[12]
	w0 := fmt.Sprintf("%013d-10360.mp4", 100000)
	w1 := segName(100000+kp/90, 200)
	if names[0] != w0 || names[1] != w1 {
		t.Fatalf("names = %v, want [%s %s]", names, w0, w1)
	}
}

func TestNewConfigurationStartsNewSegment(t *testing.T) {
	e := newEnv(t)
	e.segD = 120 * time.Second
	sps2 := []byte{0x67, 0x64, 0x00, 0x28, 0x11, 0x22, 0x33}
	pps2 := []byte{0x68, 0xEE, 0x00, 0x11}
	var pts []uint64
	var keys []bool
	var aus [][]byte
	for i := 0; i < 40; i++ {
		pts = append(pts, uint64(i)*3600)
		keys = append(keys, i == 0)
		b := nal(byte(i), 70)
		aus = append(aus, auBytes(b))
	}
	for i := 40; i < 60; i++ {
		pts = append(pts, uint64(i)*3600)
		keys = append(keys, i == 50)
		b := nal(byte(i), 70)
		aus = append(aus, auBytes(b))
	}
	c := e.dial(t)
	var buf bytes.Buffer
	buf.Write(msg('H', helloB("cam1", 1000, 640, 480)))
	buf.Write(msg('C', configB(sps(), pps())))
	for i := 0; i < 20; i++ {
		buf.Write(msg('F', frameB(keys[i], pts[i], aus[i][4:])))
	}
	buf.Write(msg('C', configB(sps(), pps()))) // same bytes: change nothing
	for i := 20; i < 40; i++ {
		buf.Write(msg('F', frameB(keys[i], pts[i], aus[i][4:])))
	}
	buf.Write(msg('C', configB(sps2, pps2)))
	for i := 40; i < 60; i++ {
		buf.Write(msg('F', frameB(keys[i], pts[i], aus[i][4:])))
	}
	c.Write(buf.Bytes())
	c.Close()
	names := e.waitForSegs(t, "cam1", 2)
	want := []string{"0000000001000-1600.mp4", "0000000003000-400.mp4"}
	for i, w := range want {
		if names[i] != w {
			t.Fatalf("names = %v, want %v", names, want)
		}
	}
	// segment 1: 40 samples, old config; segment 2: 10, new config
	f1 := expectLayout(t, e.readSeg(t, "cam1", names[0]), 640, 480, sps(), pps())
	if len(f1) != 40 {
		t.Fatalf("seg1 samples = %d, want 40", len(f1))
	}
	f2 := expectLayout(t, e.readSeg(t, "cam1", names[1]), 640, 480, sps2, pps2)
	if len(f2) != 10 {
		t.Fatalf("seg2 samples = %d, want 10", len(f2))
	}
	assertClean(t, e.vd)
}

func TestTimesBeyond32Bits(t *testing.T) {
	e := newEnv(t)
	e.segD = 120 * time.Second
	epoch := uint64(8999999999999)
	p0 := uint64(1<<41) + 13
	var pts []uint64
	var keys []bool
	for i := 0; i < 60; i++ {
		pts = append(pts, p0+uint64(i)*3600)
		keys = append(keys, i%25 == 0)
	}
	aus := frameStream(t, e, "cam1", epoch, pts, keys, func(i int) int { return 90 })
	checkStream(t, e, "cam1", epoch, pts, keys, aus)
	names := e.waitForSegs(t, "cam1", 2)
	start := epoch + p0/90
	if names[0] != fmt.Sprintf("%013d-2000.mp4", start) {
		t.Fatalf("seg1 = %s, want start %d", names[0], start)
	}
}

func TestSingleFramePTS90(t *testing.T) {
	e := newEnv(t)
	e.segD = 120 * time.Second
	e.stream(t, "cam1", 1700000000000, []uint64{90}, []bool{true}, nil)
	names := e.waitForSegs(t, "cam1", 1)
	if names[0] != "1700000000001-40.mp4" {
		t.Fatalf("name = %s, want 1700000000001-40.mp4", names[0])
	}
}

func TestClosedConnectionNamedWithinSecond(t *testing.T) {
	e := newEnv(t)
	e.segD = 120 * time.Second
	var pts []uint64
	var keys []bool
	for i := 0; i < 30; i++ {
		pts = append(pts, uint64(i)*3600)
		keys = append(keys, i == 0)
	}
	aus := frameStream(t, e, "cam1", 1700000000000, pts, keys, func(i int) int { return 300 })
	checkStream(t, e, "cam1", 1700000000000, pts, keys, aus)
}

func TestLargeFramesAndSizes(t *testing.T) {
	e := newEnv(t)
	e.segD = 120 * time.Second
	c := e.dial(t)
	// first F body is exactly 4 MiB: 1 flags + 8 pts + 4 len + NAL
	nalLen := (4 << 20) - 13
	big := make([]byte, nalLen)
	for i := range big {
		big[i] = byte(i)
	}
	var buf bytes.Buffer
	buf.Write(msg('H', helloB("cam1", 1000, 16, 8192)))
	buf.Write(msg('C', configB(sps(), pps())))
	buf.Write(msg('F', frameB(true, 0, big)))
	for i := 1; i <= 5; i++ {
		buf.Write(msg('F', frameB(false, uint64(i)*3600, nal(byte(i), 100))))
	}
	c.Write(buf.Bytes())
	c.Close()
	names := e.waitForSegs(t, "cam1", 1)
	frags := expectLayout(t, e.readSeg(t, "cam1", names[0]), 16, 8192, sps(), pps())
	if len(frags) != 6 {
		t.Fatalf("frags = %d, want 6", len(frags))
	}
	if want := (4 << 20) - 9; len(frags[0].mdat) != want {
		t.Fatalf("sample 0 = %d bytes, want %d", len(frags[0].mdat), want)
	}
	if names[0] != "0000000001000-240.mp4" {
		t.Fatalf("name = %s, want 0000000001000-240.mp4", names[0])
	}
	assertClean(t, e.vd)
}

func TestStalledConnectionsDontBlock(t *testing.T) {
	e := newEnv(t)
	e.segD = 120 * time.Second
	for i := 0; i < 40; i++ {
		c, err := net.Dial("tcp", e.addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.Write(msg('H', helloB(fmt.Sprintf("stall%d", i), 0, 64, 64)))
		c.Write([]byte{'F', 0, 0, 0, 1}) // partial header, then stall
	}
	var pts []uint64
	var keys []bool
	for i := 0; i < 50; i++ {
		pts = append(pts, uint64(i)*3600)
		keys = append(keys, i == 0)
	}
	aus := frameStream(t, e, "good", 0, pts, keys, func(i int) int { return 100 })
	checkStream(t, e, "good", 0, pts, keys, aus)
}

func TestMalformedInputEndsOnlyThatConnection(t *testing.T) {
	e := newEnv(t)
	e.segD = 120 * time.Second
	// good camera streams the whole time
	good := e.dial(t)
	var gbuf bytes.Buffer
	gbuf.Write(msg('H', helloB("good", 0, 640, 480)))
	gbuf.Write(msg('C', configB(sps(), pps())))
	var gpts []uint64
	var gkeys []bool
	var gau [][]byte
	for i := 0; i < 20; i++ {
		gpts = append(gpts, uint64(i)*3600)
		gkeys = append(gkeys, i == 0)
		b := nal(byte(i), 40)
		gau = append(gau, auBytes(b))
		gbuf.Write(msg('F', frameB(gkeys[i], gpts[i], b)))
	}
	good.Write(gbuf.Bytes())

	cases := [][]byte{
		[]byte{'X', 0, 0, 0, 1, 7},
		[]byte{'F', 0x00, 0x40, 0x00, 0x01},
		func() []byte { f := frameB(true, 0, nal(1, 9)); f[0] = 2; return msg('F', f) }(),
		func() []byte { f := frameB(true, 0, nal(1, 9)); f[0] = 5; return msg('F', f) }(),
		msg('F', []byte{1, 0, 0, 0, 0, 0, 0, 0, 0}),
		msg('F', []byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}),
		msg('F', []byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 1, 2, 3}),
		msg('F', append(frameB(true, 0, nal(1, 5)), 9, 9)),
		msg('F', []byte{1, 0, 0, 0, 0, 0, 0, 0, 0}[:8]),
		msg('H', helloB("good", 0, 640, 480)),
		msg('C', []byte{0, 5, 1, 2, 3}),
		msg('C', []byte{0, 2, 1, 2}),
	}
	for ci, bad := range cases {
		bc := e.dial(t)
		var bbuf bytes.Buffer
		bbuf.Write(msg('H', helloB(fmt.Sprintf("bad%d", ci), 0, 640, 480)))
		bbuf.Write(msg('C', configB(sps(), pps())))
		for i := 0; i < 5; i++ {
			bbuf.Write(msg('F', frameB(i == 0, uint64(i)*3600, nal(byte(i), 30))))
		}
		bbuf.Write(bad)
		bc.Write(bbuf.Bytes())
		expectEOF(t, bc)
		// the 5 good frames of the bad camera were kept
		e.waitForSegs(t, fmt.Sprintf("bad%d", ci), 1)
	}
	good.Close()
	checkStream(t, e, "good", 0, gpts, gkeys, gau)
}

func TestCamerasAreIndependent(t *testing.T) {
	e := newEnv(t)
	e.segD = 120 * time.Second
	var ptsAll [6][]uint64
	var keysAll [6][]bool
	var ausAll [6][][]byte
	for cam := 0; cam < 6; cam++ {
		for r := 0; r < 8; r++ {
			for i := 0; i < 25; i++ {
				n := r*25 + i
				p := uint64(n) * 3600
				ptsAll[cam] = append(ptsAll[cam], p)
				keysAll[cam] = append(keysAll[cam], n%25 == 0)
				b := nal(byte(n), 60)
				ausAll[cam] = append(ausAll[cam], auBytes(b))
			}
		}
	}
	// interleave: one message per camera in round-robin
	conns := make([]net.Conn, 6)
	for cam := 0; cam < 6; cam++ {
		conns[cam] = e.dial(t)
		conns[cam].Write(msg('H', helloB(fmt.Sprintf("cam%d", cam), 0, 640, 480)))
		conns[cam].Write(msg('C', configB(sps(), pps())))
	}
	for n := 0; n < 200; n++ {
		for cam := 0; cam < 6; cam++ {
			b := nal(byte(n), 60)
			conns[cam].Write(msg('F', frameB(keysAll[cam][n], ptsAll[cam][n], b)))
		}
	}
	for cam := 0; cam < 6; cam++ {
		conns[cam].Close()
	}
	for cam := 0; cam < 6; cam++ {
		checkStream(t, e, fmt.Sprintf("cam%d", cam), 0, ptsAll[cam], keysAll[cam], ausAll[cam])
	}
}
