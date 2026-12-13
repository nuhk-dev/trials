package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// rawWS speaks RFC 6455 frames by hand to test protocol enforcement.
type rawWS struct {
	conn net.Conn
	br   *bufio.Reader
}

func rawDial(t *testing.T, hs *httptest.Server) *rawWS {
	t.Helper()
	return rawDialAddr(t, strings.TrimPrefix(hs.URL, "http://"))
}

func rawDialAddr(t *testing.T, addr string) *rawWS {
	t.Helper()
	var conn net.Conn
	var err error
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err = net.Dial("tcp", addr)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial %s: %v", addr, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Cleanup(func() { conn.Close() })
	fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\n"+
		"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
		"Sec-WebSocket-Version: 13\r\n\r\n", addr)
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("handshake read: %v", err)
	}
	if !strings.HasPrefix(status, "HTTP/1.1 101") {
		t.Fatalf("handshake status: %q", status)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("handshake headers: %v", err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	return &rawWS{conn: conn, br: br}
}

// mkFrame builds a client frame. Client frames must be masked.
func mkFrame(opcode byte, fin, masked, rsv1 bool, payload []byte) []byte {
	b0 := opcode
	if fin {
		b0 |= 0x80
	}
	if rsv1 {
		b0 |= 0x40
	}
	b := []byte{b0}
	n := len(payload)
	switch {
	case n < 126:
		b = append(b, byte(n))
	case n < 65536:
		b = append(b, 126, byte(n>>8), byte(n))
	default:
		b = append(b, 127)
		for i := 7; i >= 0; i-- {
			b = append(b, byte(n>>(8*uint(i))))
		}
	}
	if masked {
		b[1] |= 0x80
		key := [4]byte{0x37, 0xfa, 0x21, 0x3d}
		b = append(b, key[:]...)
		for i, ch := range payload {
			b = append(b, ch^key[i%4])
		}
	}
	return b
}

func (r *rawWS) write(t *testing.T, frames ...[]byte) {
	t.Helper()
	r.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	for _, f := range frames {
		if _, err := r.conn.Write(f); err != nil {
			t.Fatalf("raw write: %v", err)
		}
	}
}

func (r *rawWS) sendJSON(t *testing.T, s string) {
	t.Helper()
	r.write(t, mkFrame(0x1, true, true, false, []byte(s)))
}

// tryRead parses one server frame, returning a net timeout error on d.
func (r *rawWS) tryRead(d time.Duration) (fin, opcode byte, payload []byte, err error) {
	r.conn.SetReadDeadline(time.Now().Add(d))
	h := make([]byte, 2)
	if _, err = io.ReadFull(r.br, h); err != nil {
		return
	}
	if h[1]&0x80 != 0 {
		err = fmt.Errorf("server sent a masked frame")
		return
	}
	fin = h[0] & 0x80
	opcode = h[0] & 0x0f
	var size uint64
	switch l := h[1] & 0x7f; l {
	case 126:
		e := make([]byte, 2)
		if _, err = io.ReadFull(r.br, e); err != nil {
			return
		}
		size = uint64(binary.BigEndian.Uint16(e))
	case 127:
		e := make([]byte, 8)
		if _, err = io.ReadFull(r.br, e); err != nil {
			return
		}
		size = binary.BigEndian.Uint64(e)
	default:
		size = uint64(l)
	}
	if size > 1<<20 {
		err = fmt.Errorf("frame too large: %d", size)
		return
	}
	payload = make([]byte, size)
	_, err = io.ReadFull(r.br, payload)
	return
}

func (r *rawWS) readFrame(t *testing.T, d time.Duration) (fin, opcode byte, payload []byte) {
	t.Helper()
	fin, opcode, payload, err := r.tryRead(d)
	if err != nil {
		t.Fatalf("raw read: %v", err)
	}
	return
}

// readText answers server pings with pongs, skips pongs, and returns the
// next text frame. A close frame fails the test.
func (r *rawWS) readText(t *testing.T, d time.Duration) []byte {
	t.Helper()
	end := time.Now().Add(d)
	for {
		left := time.Until(end)
		if left <= 0 {
			t.Fatalf("timed out waiting for text frame")
		}
		fin, op, p, err := r.tryRead(left)
		if err != nil {
			t.Fatalf("raw read: %v", err)
		}
		if op == 0x1 && fin != 0 {
			return p
		}
		switch op {
		case 0x9:
			r.write(t, mkFrame(0xA, true, true, false, p))
		case 0xA, 0x0:
			// pong, continuation: skip
		case 0x8:
			t.Fatalf("connection closed: %q", p)
		default:
			t.Fatalf("unexpected server opcode %d", op)
		}
	}
}

// readClose waits for a close frame and returns its code.
func (r *rawWS) readClose(t *testing.T, d time.Duration) uint16 {
	t.Helper()
	_, op, p := r.readFrame(t, d)
	if op != 0x8 {
		t.Fatalf("expected close, opcode %d", op)
	}
	if len(p) < 2 {
		return 1005
	}
	return binary.BigEndian.Uint16(p)
}

// readHello consumes the hello text frame.
func (r *rawWS) readHello(t *testing.T) {
	t.Helper()
	p := r.readText(t, 5*time.Second)
	if !bytes.HasPrefix(p, []byte(`{"hello":"`)) {
		t.Fatalf("first message not hello: %s", p)
	}
}

// expectNoText asserts no message arrives within d (pings are answered).
func expectNoText(t *testing.T, r *rawWS, d time.Duration) {
	t.Helper()
	end := time.Now().Add(d)
	for {
		left := time.Until(end)
		if left <= 0 {
			return
		}
		_, op, p, err := r.tryRead(left)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return
			}
			t.Fatalf("connection broke: %v", err)
		}
		switch op {
		case 0x1:
			t.Fatalf("unexpected message: %s", p)
		case 0x8:
			t.Fatalf("connection closed: %q", p)
		case 0x9:
			r.write(t, mkFrame(0xA, true, true, false, p))
		}
	}
}

func TestProtocolCloseCodes(t *testing.T) {
	hs, _ := newTestServer(t)
	cases := []struct {
		name string
		act  func(t *testing.T, r *rawWS)
		want uint16
	}{
		{"unmasked text", func(t *testing.T, r *rawWS) {
			r.write(t, mkFrame(0x1, true, false, false, []byte(`{"sub":"a"}`)))
		}, 1002},
		{"binary message", func(t *testing.T, r *rawWS) {
			r.write(t, mkFrame(0x2, true, true, false, []byte("bin")))
		}, 1003},
		{"text over 4096", func(t *testing.T, r *rawWS) {
			r.write(t, mkFrame(0x1, true, true, false, bytes.Repeat([]byte("a"), 5000)))
		}, 1009},
		{"invalid utf-8 text", func(t *testing.T, r *rawWS) {
			r.write(t, mkFrame(0x1, true, true, false, []byte{0xff, 0xfe}))
		}, 1007},
		{"control frame over 125", func(t *testing.T, r *rawWS) {
			r.write(t, mkFrame(0x9, true, true, false, bytes.Repeat([]byte("p"), 200)))
		}, 1002},
		{"reserved bit set", func(t *testing.T, r *rawWS) {
			r.write(t, mkFrame(0x1, true, true, true, []byte("x")))
		}, 1002},
		{"unknown opcode", func(t *testing.T, r *rawWS) {
			r.write(t, mkFrame(0x3, true, true, false, []byte("x")))
		}, 1002},
		{"broken fragmentation", func(t *testing.T, r *rawWS) {
			r.write(t, mkFrame(0x1, false, true, false, []byte("a")),
				mkFrame(0x1, true, true, false, []byte("b")))
		}, 1002},
		{"fragmented control", func(t *testing.T, r *rawWS) {
			r.write(t, mkFrame(0x9, false, true, false, []byte("p")))
		}, 1002},
		{"fragmented close", func(t *testing.T, r *rawWS) {
			r.write(t, mkFrame(0x8, false, true, false, nil))
		}, 1002},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := rawDial(t, hs)
			r.readHello(t)
			c.act(t, r)
			if code := r.readClose(t, 5*time.Second); code != c.want {
				t.Fatalf("close code %d want %d", code, c.want)
			}
		})
	}
}

func TestPingAnsweredSamePayload(t *testing.T) {
	hs, _ := newTestServer(t)
	r := rawDial(t, hs)
	r.readHello(t)
	r.write(t, mkFrame(0x9, true, true, false, []byte("abc123")))
	_, op, p := r.readFrame(t, 5*time.Second)
	if op != 0xA || string(p) != "abc123" {
		t.Fatalf("pong op=%d payload=%q", op, p)
	}
}

func TestFragmentedMessageWithControlAccepted(t *testing.T) {
	hs, _ := newTestServer(t)
	r := rawDial(t, hs)
	r.readHello(t)
	r.write(t,
		mkFrame(0x1, false, true, false, []byte(`{"su`)),
		mkFrame(0x9, true, true, false, []byte("mid")),
		mkFrame(0x0, true, true, false, []byte(`b":"fr"}`)),
	)
	p := r.readText(t, 5*time.Second)
	if string(p) != `{"sub":"fr","last":0}` {
		t.Fatalf("fragmented reply: %s", p)
	}
}

func TestCloseAnsweredWithClose(t *testing.T) {
	hs, _ := newTestServer(t)
	r := rawDial(t, hs)
	r.readHello(t)
	r.write(t, mkFrame(0x8, true, true, false, []byte{0x03, 0xe8}))
	if code := r.readClose(t, 5*time.Second); code != 1000 {
		t.Fatalf("close reply code %d", code)
	}
}

func TestServerPingsWithin3s(t *testing.T) {
	hs, _ := newTestServer(t)
	r := rawDial(t, hs)
	r.readHello(t)
	_, op, _, err := r.tryRead(3 * time.Second)
	if err != nil {
		t.Fatalf("no frame within 3 s: %v", err)
	}
	if op != 0x9 {
		t.Fatalf("expected ping within 3 s, opcode %d", op)
	}
}

func TestSilentClientClosed(t *testing.T) {
	hs, _ := newTestServer(t)
	r := rawDial(t, hs)
	r.readHello(t)
	// never answer the server's pings: closed ~10 s after last activity
	end := time.Now().Add(14 * time.Second)
	for {
		left := time.Until(end)
		if left <= 0 {
			t.Fatalf("silent client was never closed")
		}
		_, op, _, err := r.tryRead(left)
		if err != nil {
			t.Fatalf("silent client read: %v", err)
		}
		if op == 0x8 {
			return
		}
		if op == 0xA || op == 0x1 {
			t.Fatalf("server sent pong/text while client silent: op %d", op)
		}
	}
}

func TestGracefulShutdown(t *testing.T) {
	goroot := os.Getenv("GOROOT")
	if goroot == "" {
		goroot = runtime.GOROOT()
	}
	gobin := filepath.Join(goroot, "bin", "go")
	if _, err := os.Stat(gobin); err != nil {
		t.Skipf("go toolchain not found at %s", gobin)
	}
	dir := t.TempDir()
	bin := dir + "/app"
	out, err := exec.Command(gobin, "build", "-o", bin, ".").CombinedOutput()
	if err != nil {
		t.Skipf("go build failed: %v\n%s", err, out)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), fmt.Sprintf("PORT=%d", port))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()

	var conn *websocket.Conn
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, _, err := websocket.DefaultDialer.Dial(fmt.Sprintf("ws://127.0.0.1:%d/ws", port), nil)
		if err == nil {
			conn = c
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no connection: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := conn.ReadMessage(); err != nil { // hello
		t.Fatalf("hello: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	_, _, err = conn.ReadMessage()
	ce, ok := err.(*websocket.CloseError)
	if !ok || ce.Code != 1001 {
		t.Fatalf("want close 1001, got %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("exit status: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("did not exit within 3 s of SIGTERM")
	}
}
