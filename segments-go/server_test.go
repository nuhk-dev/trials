package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testSPS = []byte{0x67, 0x42, 0x00, 0x1e, 0xab}
var testPPS = []byte{0x68, 0xce, 0x3c, 0x80}

func cfgBody(sps, pps []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(sps)))
	b = append(b, sps...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(pps)))
	return append(b, pps...)
}

func auBytes(nals ...[]byte) []byte {
	var b []byte
	for _, n := range nals {
		b = binary.BigEndian.AppendUint32(b, uint32(len(n)))
		b = append(b, n...)
	}
	return b
}

func frameBody(key bool, pts uint64, au []byte) []byte {
	var b []byte
	if key {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	b = binary.BigEndian.AppendUint64(b, pts)
	return append(b, au...)
}

func helloBody(cam string, epoch uint64, width, height int) []byte {
	return []byte(fmt.Sprintf(`{"camera":%q,"epoch":%d,"width":%d,"height":%d}`, cam, epoch, width, height))
}

func startTestServer(t *testing.T) (string, *server) {
	t.Helper()
	dir := t.TempDir()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &server{dir: dir, cams: map[string]*camConn{}}
	s.recoverAll()
	ready := make(chan struct{})
	close(ready)
	go s.serve(l, ready)
	t.Cleanup(func() { l.Close() })
	return l.Addr().String(), s
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func sendMsg(t *testing.T, c net.Conn, typ byte, body []byte) {
	t.Helper()
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	h := []byte{typ}
	h = binary.BigEndian.AppendUint32(h, uint32(len(body)))
	if _, err := c.Write(append(h, body...)); err != nil {
		t.Fatalf("send %c: %v", typ, err)
	}
}

func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var b [1]byte
	if _, err := c.Read(b[:]); err == nil {
		t.Fatalf("expected connection to be closed")
	}
}

// waitForFile polls until the named segment exists, then returns its bytes.
func waitForFile(t *testing.T, s *server, cam, name string) []byte {
	t.Helper()
	path := filepath.Join(s.dir, cam, name)
	deadline := time.Now().Add(5 * time.Second)
	for {
		data, err := os.ReadFile(path)
		if err == nil {
			return data
		}
		if time.Now().After(deadline) {
			list, _ := os.ReadDir(filepath.Join(s.dir, cam))
			var names []string
			for _, e := range list {
				names = append(names, e.Name())
			}
			t.Fatalf("timed out waiting for %s/%s (have %v): %v", cam, name, names, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func assertNoTemps(t *testing.T, s *server, cam string) {
	t.Helper()
	list, err := os.ReadDir(filepath.Join(s.dir, cam))
	if err != nil {
		return
	}
	for _, e := range list {
		if strings.HasPrefix(e.Name(), ".") {
			t.Errorf("leftover temp file %s", e.Name())
		}
	}
}

func assertNoSegments(t *testing.T, s *server, cam string) {
	t.Helper()
	list, err := os.ReadDir(filepath.Join(s.dir, cam))
	if err != nil {
		return // directory not even created
	}
	for _, e := range list {
		t.Errorf("unexpected file %s in %s", e.Name(), cam)
	}
}

func segmentFiles(t *testing.T, s *server, cam string) []string {
	t.Helper()
	list, _ := os.ReadDir(filepath.Join(s.dir, cam))
	var out []string
	for _, e := range list {
		if strings.HasSuffix(e.Name(), ".mp4") {
			out = append(out, e.Name())
		}
	}
	return out
}

func helloCfg(t *testing.T, c net.Conn, cam string, epoch uint64) {
	t.Helper()
	sendMsg(t, c, 'H', helloBody(cam, epoch, 640, 480))
	sendMsg(t, c, 'C', cfgBody(testSPS, testPPS))
}

func keyF(t *testing.T, pts uint64) []byte {
	return frameBody(true, pts, auBytes([]byte{0x65, 1, 2, 3, 4}))
}
func deltaF(t *testing.T, pts uint64) []byte {
	return frameBody(false, pts, auBytes([]byte{0x41, 5, 6}))
}

func TestE2EBasicSegment(t *testing.T) {
	addr, s := startTestServer(t)
	c := dial(t, addr)
	helloCfg(t, c, "cam1", 1000)
	sendMsg(t, c, 'F', keyF(t, 0))
	sendMsg(t, c, 'F', deltaF(t, 3600))
	sendMsg(t, c, 'F', deltaF(t, 7200))
	c.Close()
	data := waitForFile(t, s, "cam1", "0000000001000-120.mp4")

	boxes := subBoxes(t, data)
	if got := boxNames(boxes); len(got) != 4 || got[0] != "ftyp" || got[1] != "moov" || got[2] != "moof" || got[3] != "mdat" {
		t.Fatalf("top-level boxes %v", got)
	}
	moofKids := subBoxes(t, boxes[2].body)
	mfhd := findBox(t, moofKids, "mfhd").body
	if seq := binary.BigEndian.Uint32(mfhd[4:8]); seq != 1 {
		t.Errorf("mfhd sequence %d", seq)
	}
	trafKids := subBoxes(t, findBox(t, moofKids, "traf").body)
	tfdt := findBox(t, trafKids, "tfdt").body
	if base := binary.BigEndian.Uint32(tfdt[4:8]); base != 0 {
		t.Errorf("tfdt base %d", base)
	}
	trunBody := findBox(t, trafKids, "trun").body
	n := int(binary.BigEndian.Uint32(trunBody[4:8]))
	if n != 3 {
		t.Fatalf("trun count %d", n)
	}
	p := trunBody[12:]
	for i := 0; i < n; i++ {
		want := uint32(sampleFlagsDelta)
		if i == 0 {
			want = sampleFlagsKey
		}
		if fl := binary.BigEndian.Uint32(p[8:12]); fl != want {
			t.Errorf("sample %d flags %#x", i, fl)
		}
		p = p[12:]
	}
	assertNoTemps(t, s, "cam1")
}

func TestE2EDropBeforeKeyframe(t *testing.T) {
	addr, s := startTestServer(t)
	c := dial(t, addr)
	helloCfg(t, c, "cam2", 1000)
	sendMsg(t, c, 'F', deltaF(t, 0))
	sendMsg(t, c, 'F', deltaF(t, 3600))
	sendMsg(t, c, 'F', keyF(t, 7200))
	sendMsg(t, c, 'F', deltaF(t, 10800))
	c.Close()
	// first PTS 7200 -> start = 1000 + 80; length = (10800-7200 + 10800-7200)/90 = 80
	data := waitForFile(t, s, "cam2", "0000000001080-80.mp4")
	boxes := subBoxes(t, data)
	if got := boxNames(boxes); got[2] != "moof" {
		t.Fatalf("top-level boxes %v", got)
	}
}

func TestE2ESplitAtTwoSecondKeyframe(t *testing.T) {
	addr, s := startTestServer(t)
	c := dial(t, addr)
	helloCfg(t, c, "cam3", 0)
	sendMsg(t, c, 'F', keyF(t, 0))
	sendMsg(t, c, 'F', deltaF(t, 3600))
	sendMsg(t, c, 'F', keyF(t, 180000)) // >= 2 s: ends segment, starts a new one
	sendMsg(t, c, 'F', deltaF(t, 183600))
	c.Close()
	// The segment ends before the keyframe at 180000, whose gap from 3600
	// (176400 ticks) is the last sample's duration: (3600+176400)/90 = 2000.
	f1 := waitForFile(t, s, "cam3", "0000000000000-2000.mp4")
	f2 := waitForFile(t, s, "cam3", "0000000002000-80.mp4")
	if names := segmentFiles(t, s, "cam3"); len(names) != 2 {
		t.Errorf("files %v", names)
	}
	// second file: mfhd sequence restarts at 1, tfdt 0, keyframe flags first
	boxes := subBoxes(t, f2)
	moofKids := subBoxes(t, boxes[2].body)
	mfhd := findBox(t, moofKids, "mfhd").body
	if seq := binary.BigEndian.Uint32(mfhd[4:8]); seq != 1 {
		t.Errorf("file 2 mfhd sequence %d", seq)
	}
	_ = f1
	assertNoTemps(t, s, "cam3")
}

func TestE2EPTSGapEndsSegment(t *testing.T) {
	addr, s := startTestServer(t)
	c := dial(t, addr)
	helloCfg(t, c, "cam4", 0)
	sendMsg(t, c, 'F', keyF(t, 0))
	sendMsg(t, c, 'F', deltaF(t, 3600))
	sendMsg(t, c, 'F', deltaF(t, 3600+pts5s+1)) // > 5 s gap: ends segment, delta dropped
	sendMsg(t, c, 'F', keyF(t, 460000))         // starts a new segment
	sendMsg(t, c, 'F', deltaF(t, 463600))
	c.Close()
	waitForFile(t, s, "cam4", "0000000000000-80.mp4")
	// second segment first PTS 460000 -> start = 5111
	waitForFile(t, s, "cam4", "0000000005111-80.mp4")
	if names := segmentFiles(t, s, "cam4"); len(names) != 2 {
		t.Errorf("files %v", names)
	}
	assertNoTemps(t, s, "cam4")
}

func TestE2EConfigChangeEndsSegment(t *testing.T) {
	addr, s := startTestServer(t)
	c := dial(t, addr)
	helloCfg(t, c, "cam5", 0)
	sendMsg(t, c, 'F', keyF(t, 0))
	sendMsg(t, c, 'F', deltaF(t, 3600))
	pps2 := []byte{0x68, 0x11, 0x22, 0x33}
	sendMsg(t, c, 'C', cfgBody(testSPS, pps2))
	sendMsg(t, c, 'C', cfgBody(testSPS, pps2)) // same bytes change nothing
	sendMsg(t, c, 'F', deltaF(t, 9000))        // dropped until next keyframe
	sendMsg(t, c, 'F', keyF(t, 10800))
	c.Close()
	f1 := waitForFile(t, s, "cam5", "0000000000000-80.mp4")
	f2 := waitForFile(t, s, "cam5", "0000000000120-40.mp4")
	if bytesContains(f1, testPPS) == bytesContains(f2, testPPS) {
		t.Errorf("segment 2 should carry the new PPS only")
	}
	assertNoTemps(t, s, "cam5")
}

func bytesContains(data []byte, sub []byte) bool {
	return strings.Contains(string(data), string(sub))
}

func TestE2ETakeover(t *testing.T) {
	addr, s := startTestServer(t)
	a := dial(t, addr)
	helloCfg(t, a, "cam6", 0)
	sendMsg(t, a, 'F', keyF(t, 0))
	sendMsg(t, a, 'F', deltaF(t, 3600))
	// Let the server read them before a reconnect supersedes the camera;
	// a real stream is paced, and the takeover may otherwise race the reads.
	time.Sleep(100 * time.Millisecond)

	b := dial(t, addr)
	sendMsg(t, b, 'H', helloBody("cam6", 0, 640, 480))
	// old connection's segment is named at once and the old connection ends
	waitForFile(t, s, "cam6", "0000000000000-80.mp4")
	expectClosed(t, a)

	sendMsg(t, b, 'C', cfgBody(testSPS, testPPS))
	sendMsg(t, b, 'F', keyF(t, 0)) // alone in its timeline -> length 40
	b.Close()
	waitForFile(t, s, "cam6", "0000000000000-40.mp4")
	assertNoTemps(t, s, "cam6")
}

func TestE2EMalformedEndsConnKeepsSegment(t *testing.T) {
	addr, s := startTestServer(t)
	c := dial(t, addr)
	helloCfg(t, c, "cam7", 0)
	sendMsg(t, c, 'F', keyF(t, 0))
	sendMsg(t, c, 'F', deltaF(t, 3600))
	sendMsg(t, c, 'X', []byte("junk"))
	expectClosed(t, c)
	waitForFile(t, s, "cam7", "0000000000000-80.mp4")
}

func TestE2ESecondHelloEndsConn(t *testing.T) {
	addr, s := startTestServer(t)
	c := dial(t, addr)
	helloCfg(t, c, "cam8", 0)
	sendMsg(t, c, 'F', keyF(t, 0))
	sendMsg(t, c, 'H', helloBody("cam8", 0, 640, 480))
	expectClosed(t, c)
	waitForFile(t, s, "cam8", "0000000000000-40.mp4")
}

func TestE2EFrameBeforeConfigEndsConn(t *testing.T) {
	addr, s := startTestServer(t)
	c := dial(t, addr)
	sendMsg(t, c, 'H', helloBody("cam9", 0, 640, 480))
	sendMsg(t, c, 'F', keyF(t, 0))
	expectClosed(t, c)
	assertNoSegments(t, s, "cam9")
}

func TestE2EOversizeBodyEndsConn(t *testing.T) {
	addr, s := startTestServer(t)
	c := dial(t, addr)
	helloCfg(t, c, "cama", 0)
	sendMsg(t, c, 'F', keyF(t, 0))
	h := []byte{'F'}
	h = binary.BigEndian.AppendUint32(h, maxBody+1)
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	c.Write(h)
	expectClosed(t, c)
	waitForFile(t, s, "cama", "0000000000000-40.mp4")
}

func TestE2EHelloValidation(t *testing.T) {
	addr, _ := startTestServer(t)
	c := dial(t, addr)
	sendMsg(t, c, 'H', helloBody("Bad_Name", 0, 640, 480))
	expectClosed(t, c)
	c2 := dial(t, addr)
	sendMsg(t, c2, 'H', helloBody("ok", 0, 4, 480))
	expectClosed(t, c2)
}

func TestE2EOtherConnectionsUnaffected(t *testing.T) {
	addr, s := startTestServer(t)
	a := dial(t, addr)
	helloCfg(t, a, "good", 0)
	b := dial(t, addr)
	sendMsg(t, b, 'H', helloBody("bad", 0, 640, 480))
	sendMsg(t, b, 'C', cfgBody(testSPS, testPPS))
	sendMsg(t, b, 'F', []byte{1}) // malformed frame body
	expectClosed(t, b)
	sendMsg(t, a, 'F', keyF(t, 0))
	a.Close()
	waitForFile(t, s, "good", "0000000000000-40.mp4")
	assertNoSegments(t, s, "bad")
}

func TestE2EDiskFullDropsFramesNotConnection(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("read-only directory trick does not work as root")
	}
	addr, s := startTestServer(t)
	cam := "camb"
	if err := os.Mkdir(filepath.Join(s.dir, cam), 0o755); err != nil {
		t.Fatal(err)
	}
	c := dial(t, addr)
	helloCfg(t, c, cam, 0)
	// no space: the segment file cannot be created
	os.Chmod(filepath.Join(s.dir, cam), 0o500)
	sendMsg(t, c, 'F', keyF(t, 0))
	sendMsg(t, c, 'F', deltaF(t, 3600))
	// space returns; the next keyframe starts recording again
	if err := os.Chmod(filepath.Join(s.dir, cam), 0o755); err != nil {
		t.Fatal(err)
	}
	sendMsg(t, c, 'F', keyF(t, 180000))
	sendMsg(t, c, 'F', deltaF(t, 183600))
	c.Close()
	waitForFile(t, s, cam, "0000000002000-80.mp4")
}
