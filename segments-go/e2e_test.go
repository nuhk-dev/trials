package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

func TestSingleSegmentLayout(t *testing.T) {
	e := newEnv(t)
	pts := []uint64{0, 3600, 7200, 10800}
	keys := []bool{true, false, false, false}
	e.stream(t, "cam1", 1000, pts, keys, nil)
	names := e.waitForSegs(t, "cam1", 1)
	if names[0] != "0000000001000-160.mp4" {
		t.Fatalf("name = %s, want 0000000001000-160.mp4", names[0])
	}
	data := e.readSeg(t, "cam1", names[0])
	frags := expectLayout(t, data, 640, 480, sps(), pps())
	if len(frags) != 4 {
		t.Fatalf("fragments = %d, want 4", len(frags))
	}
	for i, f := range frags {
		if f.seq != uint32(i+1) {
			t.Fatalf("frag %d seq = %d", i, f.seq)
		}
		if f.base != uint32(pts[i]) {
			t.Fatalf("frag %d tfdt = %d, want %d", i, f.base, pts[i])
		}
		wantFlags := flagsNonSync
		if keys[i] {
			wantFlags = flagsSync
		}
		if f.flags != wantFlags {
			t.Fatalf("frag %d flags = %08x, want %08x", i, f.flags, wantFlags)
		}
		want := auBytes(nal(byte(i), 100+i))
		if !bytes.Equal(f.mdat, want) {
			t.Fatalf("frag %d sample bytes differ", i)
		}
	}
	assertClean(t, e.vd)
}

func TestNoFrameBeforeKeyframe(t *testing.T) {
	e := newEnv(t)
	pts := []uint64{0, 3600, 7200, 10800, 14400}
	keys := []bool{false, false, true, false, false}
	e.stream(t, "cam1", 500, pts, keys, nil)
	names := e.waitForSegs(t, "cam1", 1)
	// segment starts at pts 7200: start = 500+80 = 580,
	// last = 14400, dur = prev (3600) → length = (14400+3600-7200)/90 = 120
	if names[0] != "0000000000580-120.mp4" {
		t.Fatalf("name = %s, want 0000000000580-120.mp4", names[0])
	}
	frags := expectLayout(t, e.readSeg(t, "cam1", names[0]), 640, 480, sps(), pps())
	if len(frags) != 3 {
		t.Fatalf("fragments = %d, want 3", len(frags))
	}
}

func TestSingleFrameLength40ms(t *testing.T) {
	e := newEnv(t)
	e.stream(t, "cam1", 7, []uint64{0}, []bool{true}, nil)
	names := e.waitForSegs(t, "cam1", 1)
	if names[0] != "0000000000007-40.mp4" {
		t.Fatalf("name = %s, want 0000000000007-40.mp4", names[0])
	}
}

func TestKeyframeAt2sStartsNewSegment(t *testing.T) {
	e := newEnv(t)
	pts := []uint64{0, 3600, 176400, 180000, 183600}
	keys := []bool{true, false, false, true, false}
	e.stream(t, "cam1", 0, pts, keys, nil)
	names := e.waitForSegs(t, "cam1", 2)
	if names[0] != "0000000000000-2000.mp4" {
		t.Fatalf("seg1 = %s, want 0000000000000-2000.mp4 (end = keyframe PTS)", names[0])
	}
	if names[1] != "0000000002000-80.mp4" {
		t.Fatalf("seg2 = %s, want 0000000002000-80.mp4", names[1])
	}
	if frags := expectLayout(t, e.readSeg(t, "cam1", names[0]), 640, 480, sps(), pps()); len(frags) != 3 {
		t.Fatal("seg1 frags")
	}
	frags := expectLayout(t, e.readSeg(t, "cam1", names[1]), 640, 480, sps(), pps())
	if len(frags) != 2 {
		t.Fatalf("seg2 frags = %d", len(frags))
	}
	if frags[0].seq != 1 || frags[1].seq != 2 {
		t.Fatal("mfhd sequence numbers must rise from 1 in each file")
	}
	if frags[0].base != 0 {
		t.Fatalf("seg2 tfdt of first sample = %d, want 0", frags[0].base)
	}
	assertClean(t, e.vd)
}

func TestNonKeyframeAt60sEndsSegment(t *testing.T) {
	e := newEnv(t)
	var pts []uint64
	var keys []bool
	// frames every 45000 ticks (500 ms) to keep the test light on fsyncs
	for p := uint64(0); p <= 5490000; p += 45000 {
		pts = append(pts, p)
		keys = append(keys, p == 0 || p == 5445000)
	}
	e.stream(t, "cam1", 0, pts, keys, nil)
	names := e.waitForSegs(t, "cam1", 2)
	// seg1: pts 0..5355000; ends at the first frame >= 60 s (5400000, not a
	// keyframe): dur = 45000 → end = 5400000 → length = 60000.
	if names[0] != "0000000000000-60000.mp4" {
		t.Fatalf("seg1 = %s, want 0000000000000-60000.mp4", names[0])
	}
	// 5400000 is not recorded; keyframe 5445000 opens seg2, 5490000 extends
	// it: length = (5490000+45000-5445000)/90 = 1000; start = 60500
	if names[1] != "00000000060500-1000.mp4" {
		t.Fatalf("seg2 = %s, want 00000000060500-1000.mp4", names[1])
	}
	total := 0
	for _, n := range names {
		total += len(expectLayout(t, e.readSeg(t, "cam1", n), 640, 480, sps(), pps()))
	}
	if want := len(pts) - 1; total != want {
		t.Fatalf("total samples = %d, want %d", total, want)
	}
	assertClean(t, e.vd)
}

func TestPTSJumpEndsSegment(t *testing.T) {
	e := newEnv(t)
	pts := []uint64{0, 3600, 7200, 458000, 461600}
	keys := []bool{true, false, false, false, true}
	e.stream(t, "cam1", 1, pts, keys, nil)
	names := e.waitForSegs(t, "cam1", 2)
	// 458000 > 7200+450000: jump ends seg1; the frame itself is not recorded.
	if names[0] != "0000000000001-120.mp4" {
		t.Fatalf("seg1 = %s, want 0000000000001-120.mp4", names[0])
	}
	// 461600 (keyframe) opens seg2; start = 1 + 461600/90 = 1+5128
	if names[1] != "0000000005129-40.mp4" {
		t.Fatalf("seg2 = %s, want 0000000005129-40.mp4", names[1])
	}
	frags := expectLayout(t, e.readSeg(t, "cam1", names[0]), 640, 480, sps(), pps())
	if len(frags) != 3 {
		t.Fatalf("seg1 frags = %d, want 3", len(frags))
	}
}

func TestPTSBackwardsEndsSegment(t *testing.T) {
	e := newEnv(t)
	pts := []uint64{0, 3600, 1800, 9000}
	keys := []bool{true, false, false, true}
	e.stream(t, "cam1", 0, pts, keys, nil)
	names := e.waitForSegs(t, "cam1", 2)
	if names[0] != "0000000000000-80.mp4" {
		t.Fatalf("seg1 = %s, want 0000000000000-80.mp4", names[0])
	}
	if names[1] != "0000000000100-40.mp4" {
		t.Fatalf("seg2 = %s, want 0000000000100-40.mp4", names[1])
	}
}

func TestConfigChangeEndsSegment(t *testing.T) {
	e := newEnv(t)
	c := e.dial(t)
	sps2 := []byte{0x67, 0x64, 0x00, 0x1F, 0x01, 0x02, 0x03}
	var b bytes.Buffer
	b.Write(msg('H', helloB("cam1", 0, 640, 480)))
	b.Write(msg('C', configB(sps(), pps())))
	b.Write(msg('F', frameB(true, 0, nal(1, 50))))
	b.Write(msg('F', frameB(false, 3600, nal(2, 50))))
	b.Write(msg('C', configB(sps2, pps())))
	b.Write(msg('C', configB(sps2, pps()))) // same bytes change nothing
	b.Write(msg('F', frameB(false, 7200, nal(3, 50)))) // skipped (no keyframe)
	b.Write(msg('F', frameB(true, 10800, nal(4, 50))))
	c.Write(b.Bytes())
	c.Close()
	names := e.waitForSegs(t, "cam1", 2)
	if names[0] != "0000000000000-80.mp4" {
		t.Fatalf("seg1 = %s, want 0000000000000-80.mp4", names[0])
	}
	if names[1] != "0000000000120-40.mp4" {
		t.Fatalf("seg2 = %s, want 0000000000120-40.mp4", names[1])
	}
	frags := expectLayout(t, e.readSeg(t, "cam1", names[0]), 640, 480, sps(), pps())
	if len(frags) != 2 {
		t.Fatalf("seg1 frags = %d, want 2", len(frags))
	}
	expectLayout(t, e.readSeg(t, "cam1", names[1]), 640, 480, sps2, pps())
	assertClean(t, e.vd)
}

func TestProtocolViolations(t *testing.T) {
	cases := []struct {
		name string
		msgs [][]byte
	}{
		{"frame first", [][]byte{msg('F', frameB(true, 0, nal(1, 5)))}},
		{"config first", [][]byte{msg('C', configB(sps(), pps()))}},
		{"bad hello", [][]byte{msg('H', []byte(`{"camera":"a"}`))}},
		{"bad camera", [][]byte{msg('H', helloB("Bad", 0, 64, 64))}},
		{"camera too long", [][]byte{msg('H', helloB(repeat('a', 41), 0, 64, 64))}},
		{"negative epoch", [][]byte{msg('H', []byte(`{"camera":"a","epoch":-1,"width":64,"height":64}`))}},
		{"width 15", [][]byte{msg('H', helloB("a", 0, 15, 64))}},
		{"height 8193", [][]byte{msg('H', helloB("a", 0, 64, 8193))}},
		{"second hello", [][]byte{
			msg('H', helloB("a", 0, 64, 64)), msg('H', helloB("a", 0, 64, 64))}},
		{"frame before config", [][]byte{
			msg('H', helloB("a", 0, 64, 64)), msg('F', frameB(true, 0, nal(1, 5)))}},
		{"unknown type", [][]byte{
			msg('H', helloB("a", 0, 64, 64)), msg('C', configB(sps(), pps())), msg('X', []byte("x"))}},
		{"zero body length", [][]byte{
			msg('H', helloB("a", 0, 64, 64)), msg('C', configB(sps(), pps())), msg('F', nil)}},
		{"body over 4 MiB", [][]byte{
			msg('H', helloB("a", 0, 64, 64)), []byte{'C', 0x00, 0x40, 0x00, 0x01}}},
		{"bad frame flags", func() [][]byte {
			fb := frameB(true, 0, nal(1, 5))
			fb[0] = 0x02
			return [][]byte{msg('H', helloB("a", 0, 64, 64)), msg('C', configB(sps(), pps())), msg('F', fb)}
		}()},
		{"empty NAL", [][]byte{
			msg('H', helloB("a", 0, 64, 64)), msg('C', configB(sps(), pps())),
			msg('F', []byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})}},
		{"no NAL in frame", [][]byte{
			msg('H', helloB("a", 0, 64, 64)), msg('C', configB(sps(), pps())),
			msg('F', []byte{1, 0, 0, 0, 0, 0, 0, 0, 0})}},
		{"trailing bytes in frame", [][]byte{
			msg('H', helloB("a", 0, 64, 64)), msg('C', configB(sps(), pps())),
			msg('F', append(frameB(true, 0, nal(1, 5)), 9))}},
		{"config trailing bytes", [][]byte{
			msg('H', helloB("a", 0, 64, 64)), msg('C', append(configB(sps(), pps()), 9))}},
		{"config sps overflow", [][]byte{
			msg('H', helloB("a", 0, 64, 64)), msg('C', []byte{0, 200, 1, 2})}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			c := e.dial(t)
			for _, m := range tc.msgs {
				if _, err := c.Write(m); err != nil {
					t.Fatal(err)
				}
			}
			expectEOF(t, c)
			assertClean(t, e.vd)
		})
	}
}

func repeat(c byte, n int) string {
	return string(bytes.Repeat([]byte{c}, n))
}

func TestCameraReplaceEndsOld(t *testing.T) {
	e := newEnv(t)
	c1 := e.dial(t)
	c1.Write(msg('H', helloB("cam1", 0, 640, 480)))
	c1.Write(msg('C', configB(sps(), pps())))
	c1.Write(msg('F', frameB(true, 0, nal(1, 50))))
	c1.Write(msg('F', frameB(false, 3600, nal(2, 50))))

	c2 := e.dial(t)
	c2.Write(msg('H', helloB("cam1", 0, 640, 480)))
	expectEOF(t, c1)

	names := e.waitForSegs(t, "cam1", 1)
	if names[0] != "0000000000000-80.mp4" {
		t.Fatalf("seg = %s, want 0000000000000-80.mp4", names[0])
	}
	frags := expectLayout(t, e.readSeg(t, "cam1", names[0]), 640, 480, sps(), pps())
	if len(frags) != 2 {
		t.Fatalf("frags = %d, want 2", len(frags))
	}
	assertClean(t, e.vd)
}

func TestOneConnectionTroubleDoesNotAffectOthers(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 3; i++ {
		e.stream(t, fmt.Sprintf("cam%d", i), 0,
			[]uint64{0, 3600}, []bool{true, false}, nil)
	}
	// a garbage connection
	bad := e.dial(t)
	bad.Write([]byte{0, 0, 0, 0, 0, 9, 9})
	bad.Close()
	// all cameras recorded their segments
	for i := 0; i < 3; i++ {
		e.waitForSegs(t, fmt.Sprintf("cam%d", i), 1)
	}
	assertClean(t, e.vd)
}

func TestConcurrentCamerasNoLoss(t *testing.T) {
	e := newEnv(t)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var pts []uint64
			var keys []bool
			for p := uint64(0); p < 90000; p += 3600 {
				pts = append(pts, p)
				keys = append(keys, p == 0)
			}
			e.stream(t, fmt.Sprintf("cam%d", i), uint64(i)*1000, pts, keys, nil)
		}(i)
	}
	wg.Wait()
	for i := 0; i < 4; i++ {
		cam := fmt.Sprintf("cam%d", i)
		names := e.waitForSegs(t, cam, 1)
		frags := expectLayout(t, e.readSeg(t, cam, names[0]), 640, 480, sps(), pps())
		if len(frags) != 25 {
			t.Fatalf("%s frags = %d, want 25", cam, len(frags))
		}
	}
	assertClean(t, e.vd)
}

func TestDiskFullLosesFramesOnly(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: permission bits do not deny writes")
	}
	e := newEnv(t)
	if err := os.Chmod(e.vd, 0o555); err != nil {
		t.Skip(err)
	}
	defer os.Chmod(e.vd, 0o755)
	c := e.dial(t)
	c.Write(msg('H', helloB("cam1", 0, 640, 480)))
	c.Write(msg('C', configB(sps(), pps())))
	c.Write(msg('F', frameB(true, 0, nal(1, 50))))
	c.Write(msg('F', frameB(false, 3600, nal(2, 50))))
	expectStaysOpen(t, c) // frames are lost, the connection is not
	os.Chmod(e.vd, 0o755)
	// recording resumes by itself at the next keyframe, same connection
	c.Write(msg('F', frameB(true, 7200, nal(3, 50))))
	c.Close()
	names := e.waitForSegs(t, "cam1", 1)
	if names[0] != "0000000000080-40.mp4" {
		t.Fatalf("seg = %s, want 0000000000080-40.mp4", names[0])
	}
	frags := expectLayout(t, e.readSeg(t, "cam1", names[0]), 640, 480, sps(), pps())
	if len(frags) != 1 {
		t.Fatalf("frags = %d, want 1", len(frags))
	}
	assertClean(t, e.vd)
}

func expectStaysOpen(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	b := make([]byte, 1)
	_, err := c.Read(b)
	if err == nil {
		t.Fatal("server sent data unexpectedly")
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return // still open
	}
	t.Fatalf("connection was closed: %v", err)
}
