package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func closedPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := l.Addr().String()
	l.Close()
	return a
}

// The recorder comes up shortly before shutdown: everything queued while it
// was absent must still reach it (drain), not be silently discarded.
func TestSinkLateRecorderDrains(t *testing.T) {
	addr := closedPort(t)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	rc := make(chan []recMsg, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			rc <- nil
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		var msgs []recMsg
		for {
			h := make([]byte, 5)
			if _, err := io.ReadFull(br, h); err != nil {
				break
			}
			b := make([]byte, int(binary.BigEndian.Uint32(h[1:5])))
			if _, err := io.ReadFull(br, b); err != nil {
				break
			}
			msgs = append(msgs, recMsg{h[0], b})
		}
		rc <- msgs
	}()

	s := newSink(addr, "cam")
	s.enqueue('H', []byte("h"), false, true)
	s.enqueue('C', []byte("c"), false, true)
	for i := 0; i < 30; i++ {
		s.enqueue('F', []byte{byte(i)}, true, false)
		time.Sleep(10 * time.Millisecond)
	}
	s.shutdown()
	select {
	case msgs := <-rc:
		if len(msgs) != 32 {
			t.Fatalf("recorder got %d messages, want 32", len(msgs))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("recorder never got the stream")
	}
}

func TestBuildMsg(t *testing.T) {
	m := buildMsg('F', []byte{1, 2, 3})
	want := []byte{'F', 0, 0, 0, 3, 1, 2, 3}
	if !bytes.Equal(m, want) {
		t.Fatalf("got %v", m)
	}
}

// newSinkNoWriter builds a sink whose writer goroutine is not running, so the
// queue policy can be observed deterministically.
func newSinkNoWriter() *sink {
	return &sink{addr: "127.0.0.1:1", cam: "cam", wake: make(chan struct{}, 1), done: make(chan struct{})}
}

// The queue bounds the backlog: frames are dropped until a keyframe that fits.
func TestSinkDropPolicy(t *testing.T) {
	s := newSinkNoWriter()
	big := make([]byte, 1<<20) // 1 MiB
	// fill until the first non-key frame is refused
	prev := -1
	for s.qbytesForTest() != prev {
		prev = s.qbytesForTest()
		s.enqueue('F', big, false, false)
	}
	before := s.qbytesForTest()
	if before < 6<<20 {
		t.Fatalf("queue stopped growing too early: %d", before)
	}
	s.enqueue('F', big, false, false) // dropped: would exceed 8 MiB
	if s.qbytesForTest() != before {
		t.Fatal("non-key frame accepted while over budget")
	}
	// a keyframe that does not fit either is dropped
	s.enqueue('F', make([]byte, maxQueuedBytes), true, false)
	if s.qbytesForTest() != before {
		t.Fatal("oversized keyframe accepted")
	}
	// a small keyframe that fits resumes acceptance…
	s.enqueue('F', []byte{9}, true, false)
	if s.qbytesForTest() <= before {
		t.Fatal("fitting keyframe dropped")
	}
	// …and normal frames are accepted again
	q := s.qbytesForTest()
	s.enqueue('F', []byte{8}, false, false)
	if s.qbytesForTest() <= q {
		t.Fatal("no resume after keyframe")
	}
}

func (s *sink) qbytesForTest() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.qbytes
}

// H and C bypass the drop policy.
func TestSinkBypassH(t *testing.T) {
	s := newSinkNoWriter()
	for i := 0; i < 20; i++ {
		s.enqueue('F', make([]byte, 1<<20), false, false)
	}
	q := s.qbytesForTest()
	s.enqueue('H', []byte(`{}`), false, true)
	s.enqueue('C', []byte(`xx`), false, true)
	if s.qbytesForTest() != q+len(buildMsg('H', []byte(`{}`)))+len(buildMsg('C', []byte(`xx`))) {
		t.Fatal("H/C dropped")
	}
}

// A real recorder connection gets H, C, F bytes exactly as queued, and the
// connection closes within ~1s of shutdown.
func TestSinkWriteAndClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer c.Close()
		buf := make([]byte, 64*1024)
		total := 0
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		for total < 20 {
			n, err := c.Read(buf[total:])
			total += n
			if err != nil || n == 0 {
				break
			}
		}
		got <- append([]byte(nil), buf[:total]...)
	}()

	s := newSink(ln.Addr().String(), "cam")
	s.enqueue('H', []byte("hdr"), false, true)
	s.enqueue('C', []byte("cfg"), false, true)
	s.enqueue('F', []byte("frm"), true, false)

	start := time.Now()
	s.shutdown()
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("shutdown took %v", d)
	}
	b := <-got
	want := append(buildMsg('H', []byte("hdr")), buildMsg('C', []byte("cfg"))...)
	want = append(want, buildMsg('F', []byte("frm"))...)
	if !bytes.Equal(b, want) {
		t.Fatalf("wire bytes %v want %v", b, want)
	}
}

func TestSinkFlushesBeforeClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer c.Close()
		buf := make([]byte, 64*1024)
		total := 0
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			n, err := c.Read(buf[total:])
			total += n
			if err != nil || n == 0 {
				break
			}
		}
		got <- append([]byte(nil), buf[:total]...)
	}()
	s := newSink(ln.Addr().String(), "cam")
	// queue then quit: the drain must still send everything
	s.enqueue('F', bytes.Repeat([]byte{1}, 100), true, false)
	time.Sleep(50 * time.Millisecond) // let writer pick it up and connect
	s.enqueue('F', bytes.Repeat([]byte{2}, 100), false, false)
	s.shutdown()
	b := <-got
	if len(b) != 2*(5+100) {
		t.Fatalf("drained %d bytes, want %d", len(b), 2*(5+100))
	}
	var hdr [5]byte
	copy(hdr[:], b[:5])
	if hdr[0] != 'F' || binary.BigEndian.Uint32(hdr[1:5]) != 100 {
		t.Fatal("bad drain framing")
	}
}

// The first dial must not bump the generation (else H/C would be re-sent as
// duplicates on the same connection). Only a write failure resets it and
// forces a re-dial: the new connection starts again with H, C and a keyframe.
func TestSinkRedialAfterWriteFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	second := make(chan net.Conn, 1)
	go func() {
		c1, err := ln.Accept()
		if err != nil {
			return
		}
		b := make([]byte, 16)
		c1.Read(b) // consume a little so Close sends RST
		c1.Close()
		if c2, err := ln.Accept(); err == nil {
			second <- c2
		}
	}()

	s := newSink(ln.Addr().String(), "cam")
	s.enqueue('H', []byte("h"), false, true)
	deadline := time.Now().Add(5 * time.Second)
	for s.generation() == 0 && time.Now().Before(deadline) {
		s.enqueue('F', []byte{1}, true, false)
		time.Sleep(5 * time.Millisecond)
	}
	if s.generation() == 0 {
		t.Fatal("generation did not bump after recorder closed the connection")
	}
	// keep pumping until the writer re-dials and the recorder accepts again
	deadline = time.Now().Add(5 * time.Second)
	var c2 net.Conn
	for c2 == nil && time.Now().Before(deadline) {
		s.enqueue('F', []byte{2}, true, false)
		select {
		case c2 = <-second:
		case <-time.After(5 * time.Millisecond):
		}
	}
	if c2 == nil {
		t.Fatal("no re-dial after write failure")
	}
	c2.Close()
	s.shutdown()
}
