package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// --- test HTTP server -------------------------------------------------------

func startServer(t *testing.T) string {
	t.Helper()
	srv := &Server{hub: newHub(), hello: generateHello()}
	httpSrv := &http.Server{Handler: srv}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go httpSrv.Serve(ln)
	t.Cleanup(func() { httpSrv.Close() })
	return ln.Addr().String()
}

func postJSON(t *testing.T, addr, path string, body []byte) (int, []byte) {
	t.Helper()
	resp, err := http.Post("http://"+addr+path, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post %s: %v", path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// --- minimal RFC 6455 client ------------------------------------------------

// wsConn is a tiny WebSocket client used only by the tests.
type wsConn struct {
	r    *bufio.Reader
	net.Conn
}

func dialWS(t *testing.T, addr string) *wsConn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	key := base64.StdEncoding.EncodeToString(randomBytes(16))
	req := "GET /ws HTTP/1.1\r\nHost: " + addr + "\r\nUpgrade: websocket\r\n" +
		"Connection: Upgrade\r\nSec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatalf("write: %v", err)
	}
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "101") {
		t.Fatalf("bad handshake response: %q %v", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || strings.TrimSpace(line) == "" {
			break
		}
	}
	return &wsConn{r: br, Conn: c}
}

func (w *wsConn) readFrame(t *testing.T) (op byte, payload []byte) {
	t.Helper()
	var hdr [2]byte
	if _, err := io.ReadFull(w.r, hdr[:]); err != nil {
		t.Fatalf("read hdr: %v", err)
	}
	op = hdr[0] & 0x0f
	n := int64(hdr[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		io.ReadFull(w.r, b[:])
		n = int64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		io.ReadFull(w.r, b[:])
		n = int64(binary.BigEndian.Uint64(b[:]))
	}
	payload = make([]byte, n)
	if _, err := io.ReadFull(w.r, payload); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	return op, payload
}

// send writes one masked client frame.
func (w *wsConn) send(t *testing.T, op byte, payload []byte) {
	t.Helper()
	n := len(payload)
	var head [10]byte
	head[0] = op | 0x80
	var hlen int
	switch {
	case n < 126:
		head[1] = 0x80 | byte(n)
		hlen = 2
	case n < 65536:
		head[1] = 0x80 | 126
		binary.BigEndian.PutUint16(head[2:], uint16(n))
		hlen = 4
	default:
		head[1] = 0x80 | 127
		binary.BigEndian.PutUint64(head[2:], uint64(n))
		hlen = 10
	}
	var mask [4]byte
	rand.Read(mask[:])
	w.SetWriteDeadline(time.Now().Add(5 * time.Second))
	w.Write(head[:hlen])
	w.Write(mask[:])
	for i := range payload {
		payload[i] ^= mask[i&3]
	}
	w.Write(payload)
}

func (w *wsConn) sendText(t *testing.T, s string) { w.send(t, 0x1, []byte(s)) }

func (w *wsConn) readText(t *testing.T) string {
	t.Helper()
	op, p := w.readFrame(t)
	if op != 0x1 {
		t.Fatalf("expected text frame, got op=%d payload=%q", op, p)
	}
	return string(p)
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// --- tests ------------------------------------------------------------------

func TestHello(t *testing.T) {
	addr := startServer(t)
	c := dialWS(t, addr)
	defer c.Close()
	s := c.readText(t)
	var m struct {
		Hello string `json:"hello"`
	}
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("hello not json: %q (%v)", s, err)
	}
	if m.Hello == "" {
		t.Fatalf("hello empty")
	}
}

func TestSubNumberingAndOrdering(t *testing.T) {
	addr := startServer(t)
	c := dialWS(t, addr)
	defer c.Close()
	c.readText(t) // hello

	// subscribe to "a" before anything is published: last=0.
	c.sendText(t, `{"sub":"a"}`)
	resp := c.readText(t)
	var sub struct {
		Sub  string `json:"sub"`
		Last int    `json:"last"`
	}
	if err := json.Unmarshal([]byte(resp), &sub); err != nil {
		t.Fatalf("sub resp: %q", resp)
	}
	if sub.Sub != "a" || sub.Last != 0 {
		t.Fatalf("unexpected sub resp: %q", resp)
	}

	// publish 3 messages; all must arrive numbered 1,2,3 in order.
	for i := 1; i <= 3; i++ {
		postJSON(t, addr, "/publish", []byte(fmt.Sprintf(`{"topic":"a","data":"d%d"}`, i)))
	}
	for i := 1; i <= 3; i++ {
		m := c.readText(t)
		var msg struct {
			Topic string `json:"topic"`
			N     int    `json:"n"`
			Data  string `json:"data"`
		}
		if err := json.Unmarshal([]byte(m), &msg); err != nil {
			t.Fatalf("msg %q: %v", m, err)
		}
		if msg.N != i || msg.Data != fmt.Sprintf("d%d", i) {
			t.Fatalf("msg %d wrong: %q", i, m)
		}
	}
}

func TestSubscribeAfterPublishSeesOnlyNewer(t *testing.T) {
	addr := startServer(t)
	c := dialWS(t, addr)
	defer c.Close()
	c.readText(t) // hello

	// publish 2 messages first.
	postJSON(t, addr, "/publish", []byte(`{"topic":"t","data":"x1"}`))
	postJSON(t, addr, "/publish", []byte(`{"topic":"t","data":"x2"}`))

	// subscribe now: last=2, and only message 3 follows.
	c.sendText(t, `{"sub":"t"}`)
	resp := c.readText(t)
	var sub struct {
		Last int `json:"last"`
	}
	if err := json.Unmarshal([]byte(resp), &sub); err != nil {
		t.Fatalf("sub resp: %q", resp)
	}
	if sub.Last != 2 {
		t.Fatalf("expected last=2, got %d (resp=%q)", sub.Last, resp)
	}
	// message 3 must be the next frame.
	m := c.readText(t)
	var msg struct {
		N int `json:"n"`
	}
	if err := json.Unmarshal([]byte(m), &msg); err != nil {
		t.Fatalf("msg: %v", err)
	}
	if msg.N != 3 {
		t.Fatalf("expected n=3, got %q", m)
	}
}

func TestUnsubStopsMessages(t *testing.T) {
	addr := startServer(t)
	c := dialWS(t, addr)
	defer c.Close()
	c.readText(t) // hello
	c.sendText(t, `{"sub":"u"}`)
	c.readText(t) // sub ack

	postJSON(t, addr, "/publish", []byte(`{"topic":"u","data":"1"}`))
	m := c.readText(t)
	var msg struct {
		N int `json:"n"`
	}
	json.Unmarshal([]byte(m), &msg)
	if msg.N != 1 {
		t.Fatalf("expected n=1, got %q", m)
	}

	c.sendText(t, `{"unsub":"u"}`)
	unsub := c.readText(t)
	if !strings.Contains(unsub, `"unsub":"u"`) {
		t.Fatalf("unsub ack wrong: %q", unsub)
	}

	// publish more; none should arrive.
	postJSON(t, addr, "/publish", []byte(`{"topic":"u","data":"2"}`))
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	_, err := c.readFrame(t)
	if err == nil {
		t.Fatalf("expected no frames after unsub")
	}
}

func TestUnknownKeyCloses1008(t *testing.T) {
	addr := startServer(t)
	c := dialWS(t, addr)
	defer c.Close()
	c.readText(t) // hello
	c.sendText(t, `{"sub":"a","extra":1}`)
	op, p := c.readFrame(t)
	if op != 0x8 {
		t.Fatalf("expected close frame, got op=%d", op)
	}
	if len(p) >= 2 && binary.BigEndian.Uint16(p) != 1008 {
		t.Fatalf("expected 1008, got %q", p)
	}
}

func TestMalformedClientMessageCloses1008(t *testing.T) {
	addr := startServer(t)
	c := dialWS(t, addr)
	defer c.Close()
	c.readText(t) // hello
	c.sendText(t, `{"notvalid`)
	op, _ := c.readFrame(t)
	if op != 0x8 {
		t.Fatalf("expected close frame, got op=%d", op)
	}
}

func TestPublishStats(t *testing.T) {
	addr := startServer(t)
	c := dialWS(t, addr)
	defer c.Close()
	c.readText(t) // hello

	code, body := postJSON(t, addr, "/publish", []byte(`{"topic":"s","data":"hi"}`))
	if code != 200 {
		t.Fatalf("publish status %d", code)
	}
	var pub struct {
		N int `json:"n"`
	}
	if err := json.Unmarshal(body, &pub); err != nil {
		t.Fatalf("publish resp: %v", err)
	}
	if pub.N != 1 {
		t.Fatalf("expected n=1, got %d", pub.N)
	}

	code, body = postJSON(t, addr, "/stats", nil)
	if code != 200 || !strings.Contains(string(body), `"clients":1`) {
		t.Fatalf("stats %d %q", code, body)
	}
}

func TestHTTPValidation(t *testing.T) {
	addr := startServer(t)

	// malformed JSON -> 400
	code, _ := postJSON(t, addr, "/publish", []byte(`not json`))
	if code != 400 {
		t.Fatalf("malformed -> %d, want 400", code)
	}

	// bad topic -> 400
	code, _ = postJSON(t, addr, "/publish", []byte(`{"topic":"BAD","data":"x"}`))
	if code != 400 {
		t.Fatalf("bad topic -> %d, want 400", code)
	}

	// unknown path -> 404
	code, _ = postJSON(t, addr, "/nope", []byte(`{}`))
	if code != 404 {
		t.Fatalf("unknown path -> %d, want 404", code)
	}

	// wrong method on /publish -> 405
	resp, err := http.Get("http://" + addr + "/publish")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 405 {
		t.Fatalf("GET /publish -> %d, want 405", resp.StatusCode)
	}

	// too-large data -> 413
	big := strings.Repeat("z", maxDataChars+1)
	code, _ = postJSON(t, addr, "/publish", []byte(fmt.Sprintf(`{"topic":"a","data":%q}`, big)))
	if code != 413 {
		t.Fatalf("oversized data -> %d, want 413", code)
	}
}
