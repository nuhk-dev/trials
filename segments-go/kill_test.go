package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// These tests run the program as a real process (the way the scorer builds
// and runs it: go build -o app . && ./app), stream frames, SIGKILL it, and
// restart: every fsync'ed frame must be in a valid, named segment within
// 10 s, and no dot-named file may remain.

func buildApp(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "app")
	out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}

func startApp(t *testing.T, bin string, port int, vd string) *exec.Cmd {
	t.Helper()
	c := exec.Command(bin)
	c.Env = append(os.Environ(),
		"PORT="+strconv.Itoa(port), "VIDEO_DIR="+vd)
	c.Stdout, c.Stderr = nil, nil
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(10 * time.Second)
	for {
		cn, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
		if err == nil {
			cn.Close()
			return c
		}
		if time.Now().After(deadline) {
			t.Fatalf("app did not listen on %s within 10 s", addr)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// streamFrames sends hello+config+frames in real time, keyframe every 25.
func streamFrames(t *testing.T, addr string, cam string, epoch uint64, n int,
	interval time.Duration) (pts []uint64, keys []bool, aus [][]byte) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	var buf bytes.Buffer
	buf.Write(msg('H', helloB(cam, epoch, 640, 480)))
	buf.Write(msg('C', configB(sps(), pps())))
	for i := 0; i < n; i++ {
		p := uint64(i) * 3600
		k := i%25 == 0
		b := nal(byte(i), 2000)
		pts = append(pts, p)
		keys = append(keys, k)
		aus = append(aus, auBytes(b))
		buf.Write(msg('F', frameB(k, p, b)))
		if _, err := c.Write(buf.Bytes()); err != nil {
			t.Fatal(err)
		}
		buf.Reset()
		time.Sleep(interval)
	}
	return
}

// collectAll returns the samples recorded in a camera's named segments, in
// name order, with absolute PTS: (name start - epoch)*90 + tfdt. Every named
// file is checked with the full layout check; dot-files and strays fail.
func collectAll(t *testing.T, vd, cam string, epoch uint64) (pts []uint64, keys []bool, aus [][]byte) {
	t.Helper()
	dir := filepath.Join(vd, cam)
	ents, _ := os.ReadDir(dir)
	var names []string
	for _, e := range ents {
		if e.Name()[0] == '.' {
			t.Errorf("dot-file left in %s: %s", cam, e.Name())
			continue
		}
		if !segNameRe.MatchString(e.Name()) {
			t.Errorf("stray file in %s: %s", cam, e.Name())
			continue
		}
		names = append(names, e.Name())
	}
	for _, n := range names {
		data, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		frags := expectLayout(t, data, 640, 480, sps(), pps())
		var startMS uint64
		if _, err := fmt.Sscanf(n, "%d-", &startMS); err != nil {
			t.Fatalf("bad segment name %s", n)
		}
		base := (startMS - epoch) * 90
		var prev int64 = -1
		for _, f := range frags {
			if int64(f.base) <= prev {
				t.Fatalf("%s: tfdt not increasing", n)
			}
			prev = int64(f.base)
			pts = append(pts, base+uint64(f.base))
			keys = append(keys, f.flags&0x01000000 == 0)
			aus = append(aus, f.mdat)
		}
	}
	return
}

func TestKilledRecovery(t *testing.T) {
	bin := buildApp(t)
	port := freePort(t)
	vd := t.TempDir()
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	cmd := startApp(t, bin, port, vd)
	pts, keys, aus := streamFrames(t, addr, "cam1", 1700000000000, 100, 10*time.Millisecond)

	// SIGKILL: every acknowledged (fsync'ed) frame must survive the restart
	cmd.Process.Kill()
	cmd.Wait()
	startApp(t, bin, port, vd)

	deadline := time.Now().Add(10 * time.Second)
	for {
		gp, gk, ga := collectAll(t, vd, "cam1", 1700000000000)
		if len(gp) == len(pts) {
			for i := range pts {
				if gp[i] != pts[i] || gk[i] != keys[i] || !bytes.Equal(ga[i], aus[i]) {
					t.Fatalf("sample %d differs: pts %d want %d", i, gp[i], pts[i])
				}
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after restart only %d of %d frames are in segments", len(gp), len(pts))
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// TestKillWhileClosing: a burst of frames, the connection closes, and the
// process dies at once (a power cut while segments close). A file that
// carries a segment name must always be a complete, valid segment — frames
// in flight may be lost, a partly written file may never be named.
func TestKillWhileClosing(t *testing.T) {
	bin := buildApp(t)
	port := freePort(t)
	vd := t.TempDir()
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	for round := 0; round < 4; round++ {
		cmd := startApp(t, bin, port, vd)
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		buf.Write(msg('H', helloB("cam1", 1700000000000, 640, 480)))
		buf.Write(msg('C', configB(sps(), pps())))
		nf := 48 + round
		for i := 0; i < nf; i++ {
			b := nal(byte(i), 3000)
			buf.Write(msg('F', frameB(i%25 == 0, uint64(i)*3600, b)))
		}
		c.Write(buf.Bytes())
		c.Close() // the connection ends; the server finalizes the segment
		time.Sleep(time.Duration(round*15) * time.Millisecond)
		cmd.Process.Kill()
		cmd.Wait()
		c.Close()

		startApp(t, bin, port, vd)
		// every named file must pass the full check; nothing partly written
		// carries a name. Dot-files are allowed here.
		deadline := time.Now().Add(5 * time.Second)
		for {
			ents, _ := os.ReadDir(filepath.Join(vd, "cam1"))
			for _, e := range ents {
				if segNameRe.MatchString(e.Name()) {
					data, err := os.ReadFile(filepath.Join(vd, "cam1", e.Name()))
					if err != nil {
						t.Fatal(err)
					}
					expectLayout(t, data, 640, 480, sps(), pps())
				}
			}
			if time.Now().After(deadline) {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
}

// TestHelloFromStandardJSONClient: the body exactly as Python json.dumps
// writes it (spaces after ':' and ','), the way a standard client sends it.
func TestHelloFromStandardJSONClient(t *testing.T) {
	e := newEnv(t)
	c := e.dial(t)
	body := []byte(`{"camera": "pycam", "epoch": 1700000000000, "width": 640, "height": 480}`)
	var buf bytes.Buffer
	buf.Write(msg('H', body))
	buf.Write(msg('C', configB(sps(), pps())))
	buf.Write(msg('F', frameB(true, 0, nal(1, 50))))
	c.Write(buf.Bytes())
	c.Close()
	names := e.waitForSegs(t, "pycam", 1)
	if names[0] != "1700000000000-40.mp4" {
		t.Fatalf("name = %s, want 1700000000000-40.mp4", names[0])
	}
	expectLayout(t, e.readSeg(t, "pycam", names[0]), 640, 480, sps(), pps())
}
