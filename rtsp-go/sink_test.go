package main

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// --- sinkQ drop policy ---

func kf(size int, key bool) outFrame {
	return outFrame{key: key, size: size, nals: [][]byte{make([]byte, 0)}}
}

func qLen(q *sinkQ) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items) - q.idx
}

func TestSinkQDropPolicy(t *testing.T) {
	q := newSinkQ()
	mb := 1 << 20
	for i := 0; i < 9; i++ { // 9 MB queued: over 8 MB -> dropping
		q.push(kf(mb, true))
	}
	if qLen(q) != 9 {
		t.Fatalf("len %d", qLen(q))
	}
	q.push(kf(mb, false)) // dropped while dropping
	if qLen(q) != 9 {
		t.Fatalf("non-key during drop: %d", qLen(q))
	}
	q.push(kf(mb, true)) // key, 9 MB pending: does not fit
	if qLen(q) != 9 {
		t.Fatalf("key over 8MB: %d", qLen(q))
	}
	q.pending.Add(int64(-2 * mb)) // drained below 8 MB
	q.push(kf(mb, true))   // key that fits: accepted, cascade ends
	if qLen(q) != 10 {
		t.Fatalf("key accepted: %d", qLen(q))
	}
	q.push(kf(mb, false)) // normal frames flow again
	if qLen(q) != 11 {
		t.Fatalf("after resume: %d", qLen(q))
	}
}

// --- sinkWriter protocol ---

type sinkServer struct {
	t    *testing.T
	ln   net.Listener
	msgs chan [2][]byte // type byte + body
}

func newSinkServer(t *testing.T) *sinkServer {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &sinkServer{t: t, ln: ln, msgs: make(chan [2][]byte, 64)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				for {
					// h must not be reused across sends: the channel
					// carries h[:1], and a reused buffer would be mutated
					// by later reads before the test consumes the message.
					h := make([]byte, 5)
					if _, err := io.ReadFull(c, h); err != nil {
						return
					}
					n := binary.BigEndian.Uint32(h[1:5])
					body := make([]byte, n)
					if _, err := io.ReadFull(c, body); err != nil {
						return
					}
					s.msgs <- [2][]byte{h[:1], body}
				}
			}(c)
		}
	}()
	return s
}

func (s *sinkServer) expect(t *testing.T, typ byte) []byte {
	t.Helper()
	select {
	case m := <-s.msgs:
		if m[0][0] != typ {
			t.Fatalf("message type %q, want %q (body %q)", m[0], typ, m[1])
		}
		return m[1]
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout waiting for %q", typ)
		return nil
	}
}

func (s *sinkServer) expectNone() bool {
	select {
	case m := <-s.msgs:
		s.t.Fatalf("unexpected message %q", m[0])
		return true
	case <-time.After(150 * time.Millisecond):
		return false
	}
}

func (s *sinkServer) addr() string { return s.ln.Addr().String() }

func TestSinkWriterProtocol(t *testing.T) {
	srv := newSinkServer(t)
	defer srv.ln.Close()
	q := newSinkQ()
	var delivered int
	w := &sinkWriter{
		camera: "cam-1", addr: srv.addr(), q: q,
		epoch:          func() int64 { return 12345 },
		frameDelivered: func() { delivered++ },
	}
	go w.run()

	cfgA := &cfgSnap{sps: []byte{9, 255}, pps: []byte{12, 255}, w: 32, h: 32}
	q.push(outFrame{key: true, pts: 100, cfg: cfgA, nals: [][]byte{{1, 2}, {1, 3}}, size: 20})

	h := srv.expect(t, 'H')
	want := `{"camera":"cam-1","epoch":12345,"width":32,"height":32}`
	if string(h) != want {
		t.Fatalf("H body %q want %q", h, want)
	}
	c := srv.expect(t, 'C')
	wantC := []byte{0, 2, 9, 255, 0, 2, 12, 255}
	if string(c) != string(wantC) {
		t.Fatalf("C body %v", c)
	}
	f := srv.expect(t, 'F')
	wantF := []byte{1, 0, 0, 0, 0, 0, 0, 0, 100, 0, 0, 0, 2, 1, 2, 0, 0, 0, 2, 1, 3}
	if string(f) != string(wantF) {
		t.Fatalf("F body %v want %v", f, wantF)
	}

	// same config: no C
	q.push(outFrame{key: false, pts: 140, cfg: cfgA, nals: [][]byte{{1, 9}}, size: 13})
	if m := srv.expect(t, 'F'); m[0] != 0 {
		t.Fatalf("flags %d", m[0])
	}

	// config change: C before F
	cfgB := &cfgSnap{sps: []byte{9, 1}, pps: []byte{12, 255}, w: 32, h: 32}
	q.push(outFrame{key: false, pts: 180, cfg: cfgB, nals: [][]byte{{1, 9}}, size: 13})
	// C body: [2B sps len][sps][2B pps len][pps]; new SPS {9,1} at bytes 2..3.
	if c := srv.expect(t, 'C'); c[3] != 1 {
		t.Fatalf("C body %v", c)
	}
	srv.expect(t, 'F')

	if delivered != 3 {
		t.Fatalf("delivered %d", delivered)
	}
}

func TestSinkWriterSizeChangeAndRestart(t *testing.T) {
	srv := newSinkServer(t)
	defer srv.ln.Close()
	q := newSinkQ()
	w := &sinkWriter{camera: "c", addr: srv.addr(), q: q, epoch: func() int64 { return 1 }}
	go w.run()

	small := &cfgSnap{sps: []byte{7}, pps: []byte{8}, w: 16, h: 16}
	q.push(outFrame{key: true, pts: 1, cfg: small, nals: [][]byte{{0x65}}, size: 10})
	srv.expect(t, 'H')
	srv.expect(t, 'C')
	srv.expect(t, 'F')

	big := &cfgSnap{sps: []byte{7}, pps: []byte{8}, w: 64, h: 64}
	// non-key at new size: must not be sent on the old connection
	q.push(outFrame{key: false, pts: 2, cfg: big, nals: [][]byte{{0x41}}, size: 10})
	srv.expectNone()
	q.push(outFrame{key: true, pts: 3, cfg: big, nals: [][]byte{{0x65}}, size: 10})

	h := srv.expect(t, 'H')
	want := `{"camera":"c","epoch":1,"width":64,"height":64}`
	if string(h) != want {
		t.Fatalf("H %q", h)
	}
	srv.expect(t, 'C')
	f := srv.expect(t, 'F')
	if f[0] != 1 {
		t.Fatalf("first frame on new conn must be key: %v", f)
	}
}

func TestSinkWriterWaitsForKey(t *testing.T) {
	srv := newSinkServer(t)
	defer srv.ln.Close()
	q := newSinkQ()
	w := &sinkWriter{camera: "c", addr: srv.addr(), q: q, epoch: func() int64 { return 1 }}
	go w.run()
	cfg := &cfgSnap{sps: []byte{7}, pps: []byte{8}, w: 16, h: 16}
	q.push(outFrame{key: false, pts: 1, cfg: cfg, nals: [][]byte{{0x41}}, size: 10})
	srv.expectNone()
	q.push(outFrame{key: true, pts: 2, cfg: cfg, nals: [][]byte{{0x65}}, size: 10})
	srv.expect(t, 'H')
	srv.expect(t, 'C')
	srv.expect(t, 'F')
}
