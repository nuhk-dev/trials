package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type testConn struct {
	t    *testing.T
	conn net.Conn
	br   *bufio.Reader
}

func mustDialWS(t *testing.T, url string) *testConn {
	t.Helper()
	host := strings.TrimPrefix(url, "http://")
	c, err := net.Dial("tcp", host)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	key := make([]byte, 16)
	rand.Read(key)
	kb := base64.StdEncoding.EncodeToString(key)
	req := "GET /ws HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\n" +
		"Connection: Upgrade\r\nSec-WebSocket-Key: " + kb + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatalf("write req: %v", err)
	}
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	if !strings.Contains(line, "101") {
		t.Fatalf("bad status line: %q", line)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read headers: %v", err)
		}
		if l == "\r\n" || l == "\n" {
			break
		}
		if strings.HasPrefix(strings.ToLower(l), "sec-websocket-accept") {
			want := computeAccept(kb)
			if !strings.Contains(strings.TrimSpace(l), want) {
				t.Fatalf("bad accept: %q want %s", l, want)
			}
		}
	}
	return &testConn{t: t, conn: c, br: br}
}

func rawHTTPStatus(t *testing.T, url string, req string) int {
	t.Helper()
	host := strings.TrimPrefix(url, "http://")
	c, err := net.Dial("tcp", host)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatalf("write: %v", err)
	}
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 {
		t.Fatalf("bad status line %q", line)
	}
	var code int
	fmt.Sscanf(parts[1], "%d", &code)
	return code
}

// buildFrame assembles a client frame. declared, when >= 0, overrides the
// length written in the header (for oversized tests).
func buildFrame(fin bool, op byte, rsv byte, masked bool, declared int, payload []byte, key [4]byte) []byte {
	b0 := op | (rsv << 4)
	if fin {
		b0 |= 0x80
	}
	n := declared
	if n < 0 {
		n = len(payload)
	}
	var head []byte
	switch {
	case n <= 125:
		head = []byte{b0, byte(n)}
	case n <= 0xffff:
		head = []byte{b0, 126, byte(n >> 8), byte(n)}
	default:
		head = make([]byte, 10)
		head[0] = b0
		head[1] = 127
		binary.BigEndian.PutUint64(head[2:], uint64(n))
	}
	if masked {
		head[1] |= 0x80
		head = append(head, key[:]...)
		p := make([]byte, len(payload))
		for i := range payload {
			p[i] = payload[i] ^ key[i&3]
		}
		return append(head, p...)
	}
	return append(head, payload...)
}

func (tc *testConn) writeRaw(b []byte) {
	tc.t.Helper()
	tc.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := tc.conn.Write(b); err != nil {
		tc.t.Fatalf("write frame: %v", err)
	}
}

var testKey = [4]byte{0xAB, 0xCD, 0xEF, 0x01}

func (tc *testConn) sendText(s string) {
	tc.writeRaw(buildFrame(true, 0x1, 0, true, -1, []byte(s), testKey))
}

func (tc *testConn) sendJSON(v any) {
	tc.t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		tc.t.Fatalf("marshal: %v", err)
	}
	tc.sendText(string(b))
}

func (tc *testConn) readFrame() (bool, byte, []byte) {
	tc.t.Helper()
	tc.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var hdr [2]byte
	if _, err := readFull(tc.br, hdr[:]); err != nil {
		tc.t.Fatalf("read frame hdr: %v", err)
	}
	fin := hdr[0]&0x80 != 0
	op := hdr[0] & 0x0f
	n := int(hdr[1] & 0x7f)
	if hdr[1]&0x80 != 0 {
		tc.t.Fatalf("server masked a frame")
	}
	switch n {
	case 126:
		var e [2]byte
		readFull(tc.br, e[:])
		n = int(binary.BigEndian.Uint16(e[:]))
	case 127:
		var e [8]byte
		readFull(tc.br, e[:])
		n = int(binary.BigEndian.Uint64(e[:]))
	}
	p := make([]byte, n)
	if n > 0 {
		readFull(tc.br, p)
	}
	return fin, op, p
}

// readMessage assembles text messages, answering pings and ignoring pongs.
// The 10 s budget is absolute so ping replies cannot extend it forever.
func (tc *testConn) readMessage() string {
	tc.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if !time.Now().Before(deadline) {
			tc.t.Fatalf("no message within 10s")
		}
		tc.conn.SetReadDeadline(deadline)
		fin, op, p := tc.readFrameNoDeadline()
		switch op {
		case 0xFF:
			tc.t.Fatalf("connection ended while waiting for a message")
		case 0x9:
			tc.writeRaw(buildFrame(true, 0xA, 0, true, -1, p, testKey))
		case 0xA:
		case 0x8:
			tc.t.Fatalf("got close frame: %v", p)
		case 0x1:
			if !fin {
				tc.t.Fatalf("unexpected fragment")
			}
			return string(p)
		default:
			tc.t.Fatalf("unexpected opcode %x", op)
		}
	}
}

func (tc *testConn) readHello() string {
	tc.t.Helper()
	var m struct {
		Hello string `json:"hello"`
	}
	if err := json.Unmarshal([]byte(tc.readMessage()), &m); err != nil {
		tc.t.Fatalf("bad hello: %v", err)
	}
	return m.Hello
}

// readClose expects a close frame (skipping pings) and returns its code.
// The 5 s budget is absolute: pings answered inside it cannot extend it.
func (tc *testConn) readClose() int {
	tc.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if !time.Now().Before(deadline) {
			tc.t.Fatalf("expected close, timed out")
		}
		tc.conn.SetReadDeadline(deadline)
		_, op, p := tc.readFrameNoDeadline()
		switch op {
		case 0xFF:
			tc.t.Fatalf("expected close, got EOF/timeout")
		case 0x9:
			tc.writeRaw(buildFrame(true, 0xA, 0, true, -1, p, testKey))
		case 0xA:
		case 0x8:
			if len(p) >= 2 {
				return int(binary.BigEndian.Uint16(p[:2]))
			}
			return -1
		default:
			tc.t.Fatalf("expected close, got opcode %x", op)
		}
	}
}

func (tc *testConn) readFrameNoFatal() (bool, byte, []byte) {
	tc.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	return tc.readFrameNoDeadline()
}

// readFrameNoDeadline reads one frame without touching the read deadline,
// for callers that arm an absolute deadline across several frames.
func (tc *testConn) readFrameNoDeadline() (bool, byte, []byte) {
	var hdr [2]byte
	if _, err := readFull(tc.br, hdr[:]); err != nil {
		return false, 0xFF, nil
	}
	fin := hdr[0]&0x80 != 0
	op := hdr[0] & 0x0f
	n := int(hdr[1] & 0x7f)
	switch n {
	case 126:
		var e [2]byte
		if _, err := readFull(tc.br, e[:]); err != nil {
			return false, 0xFF, nil
		}
		n = int(binary.BigEndian.Uint16(e[:]))
	case 127:
		var e [8]byte
		if _, err := readFull(tc.br, e[:]); err != nil {
			return false, 0xFF, nil
		}
		n = int(binary.BigEndian.Uint64(e[:]))
	}
	p := make([]byte, n)
	if n > 0 {
		if _, err := readFull(tc.br, p); err != nil {
			return false, 0xFF, nil
		}
	}
	return fin, op, p
}

// readCloseOrEOF returns (code, true) on close, (-1, false) on abrupt EOF.
// The 5 s budget is absolute.
func (tc *testConn) readCloseOrEOF() (int, bool) {
	deadline := time.Now().Add(5 * time.Second)
	for {
		if !time.Now().Before(deadline) {
			return -1, false
		}
		tc.conn.SetReadDeadline(deadline)
		fin, op, p := tc.readFrameNoDeadline()
		switch {
		case op == 0xFF:
			return -1, false
		case op == 0x9:
			tc.writeRaw(buildFrame(true, 0xA, 0, true, -1, p, testKey))
		case op == 0xA:
		case op == 0x8 && fin:
			if len(p) >= 2 {
				return int(binary.BigEndian.Uint16(p[:2])), true
			}
			return -1, true
		default:
			return -1, false
		}
	}
}

func readFull(r *bufio.Reader, p []byte) (int, error) {
	got := 0
	for got < len(p) {
		n, err := r.Read(p[got:])
		got += n
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

var errNoData = errors.New("no data")

// expectNoMessage asserts nothing arrives within d (ignoring pings). The
// deadline is absolute: answering a ping must not extend the window, or a
// server that pings every 2 s would keep this looping forever.
func (tc *testConn) expectNoMessage(d time.Duration) error {
	deadline := time.Now().Add(d)
	for {
		if !time.Now().Before(deadline) {
			return nil
		}
		tc.conn.SetReadDeadline(deadline)
		fin, op, p := tc.readFrameNoDeadline()
		if op == 0xFF {
			return nil // read error/timeout: nothing came
		}
		switch op {
		case 0x9:
			tc.writeRaw(buildFrame(true, 0xA, 0, true, -1, p, testKey))
		case 0xA:
		case 0x1:
			_ = fin
			return fmt.Errorf("unexpected message: %s", p)
		case 0x8:
			return fmt.Errorf("unexpected close: %v", p)
		}
	}
}

func (tc *testConn) sub(topic string) uint64 {
	tc.t.Helper()
	tc.sendJSON(map[string]string{"sub": topic})
	return tc.subAck(topic)
}

func (tc *testConn) subAck(topic string) uint64 {
	tc.t.Helper()
	for {
		var m struct {
			Sub  string `json:"sub"`
			Last uint64 `json:"last"`
		}
		line := tc.readMessage()
		if err := json.Unmarshal([]byte(line), &m); err == nil && m.Sub == topic {
			return m.Last
		}
		// tolerate interleaved topic messages before the ack
		if strings.Contains(line, `"topic"`) {
			continue
		}
		tc.t.Fatalf("expected sub ack, got %s", line)
	}
}

func (tc *testConn) readMsg(topic string) (uint64, string) {
	tc.t.Helper()
	var m struct {
		Topic string `json:"topic"`
		N     uint64 `json:"n"`
		Data  string `json:"data"`
	}
	if err := json.Unmarshal([]byte(tc.readMessage()), &m); err != nil {
		tc.t.Fatalf("bad message: %v", err)
	}
	if m.Topic != topic {
		tc.t.Fatalf("topic = %q, want %q", m.Topic, topic)
	}
	return m.N, m.Data
}

func httpDo(t *testing.T, url string, method, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("req: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	return resp
}

func publish(t *testing.T, url, topic, data string) uint64 {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"topic": topic, "data": data})
	resp := httpDo(t, url+"/publish", "POST", string(b))
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("publish status = %d", resp.StatusCode)
	}
	var m struct {
		N uint64 `json:"n"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatalf("decode publish: %v", err)
	}
	return m.N
}

func statsOf(t *testing.T, url string) (int, int) {
	t.Helper()
	resp := httpDo(t, url+"/stats", "GET", "")
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("stats status = %d", resp.StatusCode)
	}
	var m struct {
		Clients int `json:"clients"`
		Dropped int `json:"dropped"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	return m.Clients, m.Dropped
}
