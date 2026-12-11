package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

// newRealServer runs the exact server configuration main() uses (timeouts
// included) on a random port, so tests can check slow-connection behavior.
func newRealServer(t *testing.T) (*hub, string) {
	t.Helper()
	h := newHub()
	srv := newHTTPServer(h)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return h, "http://" + ln.Addr().String()
}

func mustDial(t *testing.T, host string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", host, 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// waitClosed reports whether the server closed c by the deadline, tolerating
// bytes flushed first (e.g. an error reply written before the teardown).
func waitClosed(c net.Conn, deadline time.Time) bool {
	buf := make([]byte, 128)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return false
		}
		c.SetReadDeadline(time.Now().Add(rem))
		_, err := c.Read(buf)
		if err == nil {
			continue
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return false // still open when the deadline passed
		}
		return true // EOF or reset: the server ended it
	}
}

// TestStalledRequestsAreClosedAndHoldUpNothing mirrors the scored scenario:
// 90 half-made requests of three kinds must all be closed by the server
// within 14 s, and a publish in the middle must return n=1 within 1 s.
func TestStalledRequestsAreClosedAndHoldUpNothing(t *testing.T) {
	_, url := newRealServer(t)
	host := strings.TrimPrefix(url, "http://")

	const perKind = 30
	var stalled []net.Conn
	stallStart := time.Now()

	// kind 1: connected, sends nothing at all
	for i := 0; i < perKind; i++ {
		stalled = append(stalled, mustDial(t, host))
	}
	// kind 2: a partial request header, never finished
	partial := "GET /ws HTTP/1.1\r\nHost"
	for i := 0; i < perKind; i++ {
		c := mustDial(t, host)
		if _, err := c.Write([]byte(partial)); err != nil {
			t.Fatalf("write partial: %v", err)
		}
		stalled = append(stalled, c)
	}
	// kind 3: complete headers, body stalls after one byte
	headers := "POST /publish HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 90\r\n\r\n"
	for i := 0; i < perKind; i++ {
		c := mustDial(t, host)
		if _, err := c.Write([]byte(headers + "{")); err != nil {
			t.Fatalf("write stalled body: %v", err)
		}
		stalled = append(stalled, c)
	}

	t0 := time.Now()
	if n := publish(t, url, "x", "y"); n != 1 || time.Since(t0) > time.Second {
		t.Fatalf("publish during stalls: n=%d after %v, want 1 within 1s", n, time.Since(t0))
	}

	deadline := stallStart.Add(14 * time.Second)
	unclosed := 0
	for i, c := range stalled {
		if !waitClosed(c, deadline) {
			unclosed++
			if unclosed <= 3 {
				t.Errorf("stalled connection %d (kind %d) was not closed by the server", i, i/perKind)
			}
		}
	}
	if unclosed > 0 {
		t.Fatalf("closed %d of %d stalled connections, want all", len(stalled)-unclosed, len(stalled))
	}
}

// readResponse reads one complete HTTP response off a keep-alive connection.
func readResponse(t *testing.T, br *bufio.Reader) (int, string) {
	t.Helper()
	tp := textproto.NewReader(br)
	line, err := tp.ReadLine()
	if err != nil {
		t.Fatalf("status line: %v", err)
	}
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 {
		t.Fatalf("bad status line %q", line)
	}
	var code int
	if _, err := fmt.Sscanf(parts[1], "%d", &code); err != nil {
		t.Fatalf("bad status code %q", parts[1])
	}
	hdr, err := tp.ReadMIMEHeader()
	if err != nil {
		t.Fatalf("headers: %v", err)
	}
	body := ""
	if cl := hdr.Get("Content-Length"); cl != "" {
		var n int
		fmt.Sscanf(cl, "%d", &n)
		b := make([]byte, n)
		if _, err := io.ReadFull(br, b); err != nil {
			t.Fatalf("body: %v", err)
		}
		body = string(b)
	}
	return code, body
}

// TestStandardClientRequests puts requests on the wire exactly as a standard
// client library would: JSON bodies as Python json.dumps writes them (spaces
// after ':' and ','), ordinary headers, keep-alive reuse like requests.Session.
func TestStandardClientRequests(t *testing.T) {
	_, url := newRealServer(t)
	host := strings.TrimPrefix(url, "http://")
	c := mustDial(t, host)
	br := bufio.NewReader(c)

	request := func(raw string) (int, string) {
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte(raw)); err != nil {
			t.Fatalf("write: %v", err)
		}
		return readResponse(t, br)
	}
	post := func(body string) (int, string) {
		return request("POST /publish HTTP/1.1\r\n" +
			"Host: " + host + "\r\n" +
			"User-Agent: python-requests/2.32.3\r\n" +
			"Accept-Encoding: gzip, deflate\r\n" +
			"Accept: */*\r\n" +
			"Connection: keep-alive\r\n" +
			"Content-Type: application/json\r\n" +
			"Content-Length: " + fmt.Sprint(len(body)) + "\r\n\r\n" +
			body)
	}

	code, resp := post(`{"topic": "py", "data": "hello world"}`)
	if code != 200 {
		t.Fatalf("status = %d, want 200", code)
	}
	var m struct {
		N uint64 `json:"n"`
	}
	if err := json.Unmarshal([]byte(resp), &m); err != nil || m.N != 1 {
		t.Fatalf("body = %q, want n=1", resp)
	}

	// reuse the connection like requests.Session
	code, resp = post(`{"topic": "py", "data": "again"}`)
	if code != 200 {
		t.Fatalf("status on reused conn = %d, want 200", code)
	}
	if err := json.Unmarshal([]byte(resp), &m); err != nil || m.N != 2 {
		t.Fatalf("body = %q, want n=2", resp)
	}

	code, resp = request("GET /stats HTTP/1.1\r\n" +
		"Host: " + host + "\r\n" +
		"User-Agent: python-requests/2.32.3\r\n" +
		"Accept: */*\r\n" +
		"Connection: keep-alive\r\n\r\n")
	if code != 200 {
		t.Fatalf("stats status = %d, want 200", code)
	}
	var st struct {
		Clients int `json:"clients"`
		Dropped int `json:"dropped"`
	}
	if err := json.Unmarshal([]byte(resp), &st); err != nil || st.Clients != 0 || st.Dropped != 0 {
		t.Fatalf("stats body = %q", resp)
	}

	// subscribe over WebSocket with a json.dumps-style message (note the
	// spaces), then deliver a json.dumps-style publish body.
	tc := mustDialWS(t, url)
	tc.readHello()
	tc.sendText(`{"sub": "py"}`)
	var ack struct {
		Sub  string `json:"sub"`
		Last uint64 `json:"last"`
	}
	line := tc.readMessage()
	if err := json.Unmarshal([]byte(line), &ack); err != nil || ack.Sub != "py" || ack.Last != 2 {
		t.Fatalf("sub ack = %s, want sub=py last=2", line)
	}
	if code, _ := post(`{"topic": "py", "data": "live"}`); code != 200 {
		t.Fatalf("spaced publish status = %d", code)
	}
	if n, d := tc.readMsg("py"); n != 3 || d != "live" {
		t.Fatalf("ws got %d/%q, want 3/live", n, d)
	}
}
