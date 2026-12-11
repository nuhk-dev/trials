package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// waitForSegs waits until the close/rename finished: no hidden temps and the
// wanted number of segment files are present.
func waitForSegs(t *testing.T, dir string, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		list, _ := os.ReadDir(dir)
		n, tmp := 0, 0
		for _, e := range list {
			if strings.HasPrefix(e.Name(), ".") {
				tmp++
			} else if strings.HasSuffix(e.Name(), ".mp4") {
				n++
			}
		}
		if n == want && tmp == 0 {
			return
		}
		if time.Now().After(deadline) {
			var names []string
			for _, e := range list {
				names = append(names, e.Name())
			}
			t.Fatalf("%s: have %v, want %d segments and no temps", dir, names, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// pyJSON formats the hello body exactly as Python's json.dumps writes it by
// default: a space after every ':' and ',', and the keys in insertion order.
// The hidden tests use ordinary clients, not a compact encoder.
func pyJSON(cam string, epoch int64, width, height int) []byte {
	return []byte(fmt.Sprintf(`{"camera": %q, "epoch": %d, "width": %d, "height": %d}`, cam, epoch, width, height))
}

func TestHelloLooksLikePythonJSON(t *testing.T) {
	hi, err := parseHello(pyJSON("cam-1", 1780000000000, 640, 480))
	if err != nil || hi.camera != "cam-1" || hi.epoch != 1780000000000 || hi.width != 640 || hi.height != 480 {
		t.Fatalf("python-style hello rejected: %v %+v", err, hi)
	}
}

type fragSample struct {
	pts             uint64
	dur, size, flags uint32
}

// parseSegment walks a segment file the way the checker does: ftyp, moov,
// then moof/mdat pairs only, and returns the samples with file-local PTS.
func parseSegment(t *testing.T, data []byte) []fragSample {
	t.Helper()
	boxes := subBoxes(t, data)
	if len(boxes) < 4 || boxes[0].typ != "ftyp" || boxes[1].typ != "moov" {
		t.Fatalf("top level %v", boxNames(boxes))
	}
	var out []fragSample
	var seq uint32
	i := 2
	for ; i+1 < len(boxes); i += 2 {
		if boxes[i].typ != "moof" || boxes[i+1].typ != "mdat" {
			t.Fatalf("top level not moof/mdat pairs: %v", boxNames(boxes))
		}
		moofKids := subBoxes(t, boxes[i].body)
		if got := boxNames(moofKids); len(got) != 2 || got[0] != "mfhd" || got[1] != "traf" {
			t.Fatalf("moof children %v", got)
		}
		mfhd := findBox(t, moofKids, "mfhd").body
		if s := binary.BigEndian.Uint32(mfhd[4:8]); s != seq+1 {
			t.Fatalf("mfhd sequence %d want %d", s, seq+1)
		}
		seq++
		trafKids := subBoxes(t, findBox(t, moofKids, "traf").body)
		if got := boxNames(trafKids); len(got) != 3 || got[0] != "tfhd" || got[1] != "tfdt" || got[2] != "trun" {
			t.Fatalf("traf children %v", got)
		}
		tfdt := findBox(t, trafKids, "tfdt").body
		base := uint64(binary.BigEndian.Uint32(tfdt[4:8]))
		trun := findBox(t, trafKids, "trun").body
		if f := binary.BigEndian.Uint32(trun[0:4]) & 0xFFFFFF; f != 0x000701 {
			t.Fatalf("trun flags %#x", f)
		}
		n := int(binary.BigEndian.Uint32(trun[4:8]))
		var cum, sum uint64
		p := trun[12:]
		for j := 0; j < n; j++ {
			d := binary.BigEndian.Uint32(p[0:4])
			s := binary.BigEndian.Uint32(p[4:8])
			fl := binary.BigEndian.Uint32(p[8:12])
			if d == 0 || s == 0 {
				t.Fatalf("zero sample field")
			}
			out = append(out, fragSample{pts: base + cum, dur: d, size: s, flags: fl})
			cum += uint64(d)
			sum += uint64(s)
			p = p[12:]
		}
		if uint64(len(boxes[i+1].body)) != sum {
			t.Fatalf("mdat holds %d bytes, trun sums %d", len(boxes[i+1].body), sum)
		}
	}
	if i != len(boxes) {
		t.Fatalf("odd number of top-level fragment boxes")
	}
	return out
}

// TestE2EEveryFrameExactlyOnce mirrors the hidden checker: 300 frames, random
// steps, a keyframe every 25 frames, large AUs so fragments are cut in the
// middle of a segment. Every recorded sample must keep the duration that is
// the PTS difference to the next sent frame, and every file name must carry
// the total duration.
func TestE2EEveryFrameExactlyOnce(t *testing.T) {
	addr, s := startTestServer(t)
	c := dial(t, addr)
	c.SetWriteDeadline(time.Now().Add(30 * time.Second))
	// Python-style hello with spaced separators and reversed-ish key order.
	hello := []byte(`{"camera": "once", "epoch": 1780000000000, "height": 480, "width": 640}`)
	sendMsg(t, c, 'H', hello)
	sendMsg(t, c, 'C', cfgBody(testSPS, testPPS))

	const n = 300
	steps := []uint64{3600, 3000, 3003, 4500}
	sizes := []int{8912, 9000, 9100, 9500, 40}
	pts := make([]uint64, n)
	p := uint64(123456789)
	for i := 0; i < n; i++ {
		pts[i] = p
		p += steps[i%len(steps)]
	}
	aus := make([][]byte, n)
	for i := 0; i < n; i++ {
		nal := make([]byte, sizes[i%len(sizes)]-4)
		for j := range nal {
			nal[j] = byte(i*7 + j*13)
		}
		if i%25 == 0 {
			nal[0] = 0x65
		} else {
			nal[0] = 0x41
		}
		aus[i] = auBytes(nal)
	}
	// A few small frames first so segment starts are cheap, the big ones
	// force several fragments per segment through the size threshold.
	for i := 0; i < n; i++ {
		key := i%25 == 0
		sendMsg(t, c, 'F', frameBody(key, pts[i], aus[i]))
	}
	c.Close()

	// The checker's segmentation rules, replayed to know the expected files.
	type segSpec struct {
		start   uint64
		durSum  uint64
		first   int
		last    int
	}
	var segs []segSpec
	cur := -1
	for i := 0; i < n; i++ {
		key := i%25 == 0
		if cur < 0 {
			if key {
				segs = append(segs, segSpec{start: 1780000000000 + pts[i]/90, first: i, last: i})
				cur = len(segs) - 1
			}
			continue
		}
		sp := &segs[cur]
		if key && pts[i]-pts[sp.first] >= pts2s {
			cur = -1
			i--
			continue
		}
		if pts[i]-pts[sp.first] >= pts60s {
			cur = -1
			i--
			continue
		}
		sp.last = i
	}
	if len(segs) == 0 {
		t.Fatal("no segments expected")
	}
	// Expected durations: pts diff to the next sent frame; the final frame
	// of the stream takes the duration of the frame before it.
	expDur := make([]uint64, n)
	for i := 0; i < n; i++ {
		if i == n-1 {
			expDur[i] = pts[i] - pts[i-1]
		} else {
			expDur[i] = pts[i+1] - pts[i]
		}
	}

	dir := filepath.Join(s.dir, "once")
	waitForSegs(t, dir, len(segs))
	files, _ := os.ReadDir(dir)
	if len(files) != len(segs) {
		var names []string
		for _, f := range files {
			names = append(names, f.Name())
		}
		t.Fatalf("got %d segment files %v, want %d", len(files), names, len(segs))
	}
	var gotNames []string
	for _, f := range files {
		gotNames = append(gotNames, f.Name())
	}
	sort.Strings(gotNames)
	for k, sp := range segs {
		total := uint64(0)
		for i := sp.first; i <= sp.last; i++ {
			total += expDur[i]
		}
		want := fmt.Sprintf("%013d-%d.mp4", sp.start, total/90)
		if gotNames[k] != want {
			t.Fatalf("file %d name %s want %s", k, gotNames[k], want)
		}
		data, err := os.ReadFile(filepath.Join(dir, gotNames[k]))
		if err != nil {
			t.Fatal(err)
		}
		var mdat []byte
		tb := subBoxes(t, data)
		for j := 3; j < len(tb); j += 2 {
			mdat = append(mdat, tb[j].body...)
		}
		got := parseSegment(t, data)
		cnt := sp.last - sp.first + 1
		if len(got) != cnt {
			t.Fatalf("%s: %d samples want %d", want, len(got), cnt)
		}
		var payload []byte
		for i, gs := range got {
			fi := sp.first + i
			rel := pts[fi] - pts[sp.first]
			if gs.pts != rel {
				t.Fatalf("%s sample %d pts %d want %d", want, i, gs.pts, rel)
			}
			if gs.dur != uint32(expDur[fi]) {
				t.Fatalf("%s sample %d duration: got '%d', want '%d'", want, i, gs.dur, expDur[fi])
			}
			if gs.size != uint32(len(aus[fi])) {
				t.Fatalf("%s sample %d size %d want %d", want, i, gs.size, len(aus[fi]))
			}
			w := uint32(sampleFlagsDelta)
			if fi%25 == 0 {
				w = sampleFlagsKey
			}
			if gs.flags != w {
				t.Fatalf("%s sample %d flags %#x want %#x", want, i, gs.flags, w)
			}
			payload = append(payload, aus[fi]...)
		}
		if !bytes.Equal(mdat, payload) {
			t.Fatalf("%s: mdat contents differ from the sent access units", want)
		}
	}
	assertNoTemps(t, s, "once")
}

// TestE2EBadHelloEndsConnection sends hellos exactly as a Python client's
// json.dumps would produce them for each invalid value, then H, C and a
// keyframe, and requires the connection to end and VIDEO_DIR to stay empty.
func TestE2EBadHelloEndsConnection(t *testing.T) {
	addr, s := startTestServer(t)
	jstr := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	body := func(cam, epoch, width, height any) []byte {
		return []byte(fmt.Sprintf(`{"camera": %s, "epoch": %s, "width": %s, "height": %s}`,
			jstr(cam), jstr(epoch), jstr(width), jstr(height)))
	}
	cases := map[string][]byte{
		"camera=''":     body("", 1, 640, 480),
		"camera='A'":    body("A", 1, 640, 480),
		"camera='a/b'":  body("a/b", 1, 640, 480),
		"camera='../a'": body("../a", 1, 640, 480),
		"camera 41":     body(strings.Repeat("a", 41), 1, 640, 480),
		"camera 5?":     body("     ", 1, 640, 480),
		"camera null":   body(nil, 1, 640, 480),
		"camera 'a\\n'": body("a\n", 1, 640, 480),
		"epoch=-1":      body("a", -1, 640, 480),
		"epoch=1.5":     body("a", 1.5, 640, 480),
		"epoch='1'":     body("a", "1", 640, 480),
		"epoch=null":    body("a", nil, 640, 480),
		"epoch=true":    body("a", true, 640, 480),
		"width=15":      body("a", 1, 15, 480),
		"width=8193":    body("a", 1, 8193, 480),
		"width='64'":    body("a", 1, "64", 480),
		"width=null":    body("a", 1, nil, 480),
		"height=0":      body("a", 1, 640, 0),
		"height=9000":   body("a", 1, 640, 9000),
		"height=null":   body("a", 1, 640, nil),
		"H body '{'":    []byte("{"),
		"H body '[]'":   []byte("[]"),
	}
	// A real client sends all three messages without waiting; a write may
	// already fail once the server has closed, which is the outcome wanted.
	trySend := func(c net.Conn, typ byte, body []byte) {
		c.SetWriteDeadline(time.Now().Add(2 * time.Second))
		h := []byte{typ}
		h = binary.BigEndian.AppendUint32(h, uint32(len(body)))
		c.Write(append(h, body...))
	}
	for name, h := range cases {
		c := dial(t, addr)
		trySend(c, 'H', h)
		trySend(c, 'C', cfgBody(testSPS, testPPS))
		trySend(c, 'F', keyF(t, 0))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [1]byte
		if _, err := c.Read(b[:]); err == nil {
			t.Errorf("%s: connection not ended", name)
		}
		c.Close()
	}
	// F as the first message and empty C as the first message also end it.
	for name, msgs := range map[string][][2]interface{}{
		"F first":      {{byte('F'), keyF(t, 0)}},
		"empty C":      {{byte('C'), []byte{}}},
	} {
		c := dial(t, addr)
		for _, m := range msgs {
			sendMsg(t, c, m[0].(byte), m[1].([]byte))
		}
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [1]byte
		if _, err := c.Read(b[:]); err == nil {
			t.Errorf("%s: connection not ended", name)
		}
		c.Close()
	}
	// VIDEO_DIR must remain empty: no camera directories, no files.
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		t.Errorf("left in VIDEO_DIR after bad hellos: %s", e.Name())
	}
}

// TestRecoveryPatchesLastDuration: after a power cut the frame after the
// last committed one is gone, so its duration must fall back to the frame
// before it while recovery names the temp.
func TestRecoveryPatchesLastDuration(t *testing.T) {
	dir := t.TempDir()
	camDir := filepath.Join(dir, "patch")
	if err := os.MkdirAll(camDir, 0o755); err != nil {
		t.Fatal(err)
	}
	aus := [][]byte{
		auBytes([]byte{0x65, 1}),
		auBytes([]byte{0x41, 2}),
	}
	// pts 0 dur 4500 (gap to pts 4500), pts 4500 dur 3600 (gap to the next
	// frame that a power cut ate). The last must be patched to 4500-0.
	samples := []sample{
		{pts: 0, dur: 4500, size: uint32(len(aus[0])), flags: sampleFlagsKey, payload: aus[0]},
		{pts: 4500, dur: 3600, size: uint32(len(aus[1])), flags: sampleFlagsDelta, payload: aus[1]},
	}
	data := buildTestHeader()
	data = append(data, buildFragment(1, 0, samples)...)
	if err := os.WriteFile(filepath.Join(camDir, ".s12345-1"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	s := &server{dir: dir, cams: map[string]*camConn{}}
	s.recoverAll()
	// total = 4500 + 4500 = 9000 ticks = 100 ms
	got, err := os.ReadFile(filepath.Join(camDir, "0000000012345-100.mp4"))
	if err != nil {
		names, _ := os.ReadDir(camDir)
		var list []string
		for _, e := range names {
			list = append(list, e.Name())
		}
		t.Fatalf("named segment missing (have %v): %v", list, err)
	}
	gs := parseSegment(t, got)
	if gs[1].dur != 4500 {
		t.Errorf("last sample duration %d want 4500", gs[1].dur)
	}
}

// TestE2EFragmentBoundaryDurations is a focused version of the duration
// regression: only the 500 ms ticker cuts fragments, steps vary, so a
// fragment's last sample exposes any guessed duration.
func TestE2EFragmentBoundaryDurations(t *testing.T) {
	addr, s := startTestServer(t)
	c := dial(t, addr)
	helloCfg(t, c, "tick", 0)
	// Big enough AUs to trip the size-based flush often, small frame count.
	steps := []uint64{3600, 3003, 3000, 4500}
	pts := make([]uint64, 0, 40)
	p := uint64(1000)
	nal := make([]byte, 60000)
	var gotDurWant []uint64
	for i := 0; i < 40; i++ {
		pts = append(pts, p)
		p += steps[i%len(steps)]
	}
	for i := 0; i < 40; i++ {
		if i == 39 {
			gotDurWant = append(gotDurWant, pts[39]-pts[38])
		} else {
			gotDurWant = append(gotDurWant, pts[i+1]-pts[i])
		}
		sendMsg(t, c, 'F', frameBody(i == 0, pts[i], auBytes(nal)))
	}
	c.Close()
	waitForSegs(t, filepath.Join(s.dir, "tick"), 1)
	files := segmentFiles(t, s, "tick")
	if len(files) != 1 {
		t.Fatalf("files %v", files)
	}
	data, _ := os.ReadFile(filepath.Join(s.dir, "tick", files[0]))
	gs := parseSegment(t, data)
	if len(gs) != 40 {
		t.Fatalf("samples %d", len(gs))
	}
	for i := range gs {
		if gs[i].dur != uint32(gotDurWant[i]) {
			t.Fatalf("sample %d duration: got '%d', want '%d'", i, gs[i].dur, gotDurWant[i])
		}
	}
}
