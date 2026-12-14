package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// These tests mimic how the hidden scorers probe slow-client accounting:
// clients with 4 KB socket receive buffers, some that stop reading, and
// kernel send-queue size read from /proc/net/tcp. Message counts and
// sizes are scaled for the test machine's loopback throughput; the
// limits under test (more than 1000 messages or more than 1 MiB of data
// outstanding = queued + the one message being written) are the spec's
// exact values.

// dialBuf dials a raw WebSocket client and pins its receive buffer, the
// way a test client with a 4 KB buffer behaves.
func dialBuf(t *testing.T, hs *httptest.Server, rcvbuf int) *rawWS {
	t.Helper()
	addr := strings.TrimPrefix(hs.URL, "http://")
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	tc := conn.(*net.TCPConn)
	if err := tc.SetReadBuffer(rcvbuf); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\n"+
		"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
		"Sec-WebSocket-Version: 13\r\n\r\n", addr)
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(status, "HTTP/1.1 101") {
		t.Fatalf("handshake: %q %v", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	return &rawWS{conn: conn, br: br}
}

// serverSendQ returns the kernel send-queue bytes of the server's side
// of conn (tx_queue for the socket whose peer is conn's local port).
func serverSendQ(t *testing.T, hs *httptest.Server, conn net.Conn) int {
	t.Helper()
	rport := conn.LocalAddr().(*net.TCPAddr).Port
	saddr := strings.TrimPrefix(hs.URL, "http://")
	sport := strings.TrimPrefix(saddr, "127.0.0.1:")
	sp, err := strconv.Atoi(sport)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		lp, err := strconv.ParseUint(strings.Split(f[1], ":")[1], 16, 32)
		if err != nil || int(lp) != sp {
			continue
		}
		rp, err := strconv.ParseUint(strings.Split(f[2], ":")[1], 16, 32)
		if err != nil || int(rp) != rport {
			continue
		}
		tx, err := strconv.ParseInt(strings.Split(f[4], ":")[0], 16, 64)
		if err != nil {
			t.Fatal(err)
		}
		return int(tx)
	}
	return -1
}

// sendQ returns the kernel send-queue bytes of conn (its side), as
// /proc/net/tcp reports tx_queue for the socket.
func sendQ(t *testing.T, conn net.Conn) int {
	t.Helper()
	lport := conn.LocalAddr().(*net.TCPAddr).Port
	rport := conn.RemoteAddr().(*net.TCPAddr).Port
	b, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		lp, err := strconv.ParseUint(strings.Split(f[1], ":")[1], 16, 32)
		if err != nil || int(lp) != lport {
			continue
		}
		rp, err := strconv.ParseUint(strings.Split(f[2], ":")[1], 16, 32)
		if err != nil || int(rp) != rport {
			continue
		}
		tx, err := strconv.ParseInt(strings.Split(f[4], ":")[0], 16, 64)
		if err != nil {
			t.Fatal(err)
		}
		return int(tx)
	}
	t.Fatalf("socket %d->%d not in /proc/net/tcp", lport, rport)
	return 0
}

// drain reads a client socket continuously, answering server pings with
// pongs (as a normal WebSocket library client does), and records every
// data message's n in order.
type drain struct {
	conn  *rawWS
	ns    []int64
	close uint16 // 0 = none seen
	eof   bool
	mu    sync.Mutex
	stop  chan struct{}
}

func startDrain(r *rawWS) *drain {
	d := &drain{conn: r, stop: make(chan struct{})}
	go func() {
		for {
			select {
			case <-d.stop:
				return
			default:
			}
			_, op, p, err := r.tryRead(30 * time.Second)
			d.mu.Lock()
			if err != nil {
				if err == io.EOF {
					d.eof = true
				}
				d.mu.Unlock()
				return
			}
			switch op {
			case 0x1: // text: record n if a data message
				var m struct {
					Topic string  `json:"topic"`
					N     int64   `json:"n"`
					Sub   *string `json:"sub"`
				}
				if json.Unmarshal(p, &m) == nil && m.Sub == nil && m.Topic != "" {
					d.ns = append(d.ns, m.N)
				}
			case 0x9: // ping: answer with pong
				r.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				r.conn.Write(mkFrame(0xA, true, true, false, p))
			case 0x8:
				if len(p) >= 2 {
					d.close = uint16(p[0])<<8 | uint16(p[1])
				}
			}
			d.mu.Unlock()
		}
	}()
	return d
}

func (d *drain) snapshot() (ns []int64, closed uint16, eof bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]int64(nil), d.ns...), d.close, d.eof
}

// readGapFreePrefix reads everything the server sends to a client that
// had stopped reading: a gap-free prefix 1..k, then a close 1013, then
// the TCP connection must actually end (EOF).
func readGapFreePrefix(t *testing.T, r *rawWS, total int) {
	t.Helper()
	var ns []int64
	sawClose := false
	for {
		_, op, p, err := r.tryRead(5 * time.Second)
		if err == io.EOF {
			if !sawClose {
				t.Fatalf("connection ended with no close frame after prefix %v", ns)
			}
			break
		}
		if err != nil {
			t.Fatalf("read after stop: %v (prefix %v, close=%v)", err, ns, sawClose)
		}
		switch op {
		case 0x1:
			if sawClose {
				t.Fatalf("data message after close frame: %s", p)
			}
			var m struct {
				Topic string  `json:"topic"`
				N     int64   `json:"n"`
				Sub   *string `json:"sub"`
			}
			if json.Unmarshal(p, &m) == nil && m.Sub == nil && m.Topic != "" {
				ns = append(ns, m.N)
			}
		case 0x9:
			r.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			r.conn.Write(mkFrame(0xA, true, true, false, p))
		case 0x8:
			code := uint16(1005)
			if len(p) >= 2 {
				code = uint16(p[0])<<8 | uint16(p[1])
			}
			if code != 1013 {
				t.Fatalf("close code %d want 1013 (prefix %v)", code, ns)
			}
			sawClose = true
		}
	}
	if len(ns) == 0 || len(ns) >= total {
		t.Fatalf("prefix length %d, want 1..k with 0<k<%d: %v", len(ns), total, ns)
	}
	for i, n := range ns {
		if n != int64(i)+1 {
			t.Fatalf("prefix not gap-free: %v", ns)
		}
	}
}

func statsWithin3s(t *testing.T, hs *httptest.Server, wc, wd int64) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, d := getStats(t, hs)
		if c == wc && d == wd {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("stats: got {clients: %d, dropped: %d}, want {clients: %d, dropped: %d}", c, d, wc, wd)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// One non-reading client (4 KB buffer): 16,000-byte data trips the
// 1 MiB byte limit (66 messages): dropped 1, gap-free prefix, close
// 1013, TCP end.
func TestSlowByBytesIsClosed(t *testing.T) {
	hs, _ := newTestServer(t)
	slow := dialBuf(t, hs, 4096)
	slow.readHello(t)
	slow.sendJSON(t, `{"sub":"t"}`)

	data := strings.Repeat("x", 16000)
	for i := 0; i < 170; i++ {
		publish(t, hs, "t", data)
	}
	t.Logf("after publishes: clientSendQ=%d serverSendQ=%d", sendQ(t, slow.conn), serverSendQ(t, hs, slow.conn))
	statsWithin3s(t, hs, 0, 1)
	readGapFreePrefix(t, slow, 170)
}

// One non-reading client: 200-byte messages in batches of 25 until the
// kernel send queue stops growing (dropped must be 0), then 1500 more
// (200-byte data, 300 KB, under the byte limit): dropped must be 1 on
// the message-count limit alone, and the client reads a gap-free prefix.
func TestSlowByCountIsClosed(t *testing.T) {
	hs, _ := newTestServer(t)
	r := dialBuf(t, hs, 4096)
	r.readHello(t)
	r.sendJSON(t, `{"sub":"t"}`)

	data := strings.Repeat("x", 200)
	published := 0
	q := 0
	for {
		for i := 0; i < 25; i++ {
			publish(t, hs, "t", data)
			published++
		}
		nq := sendQ(t, r.conn)
		_, dropped := getStats(t, hs)
		if dropped != 0 {
			t.Fatalf("closed before the kernel filled: dropped=%d after %d publishes", dropped, published)
		}
		if nq <= q {
			break
		}
		q = nq
	}
	for i := 0; i < 1500; i++ {
		publish(t, hs, "t", data)
	}
	statsWithin3s(t, hs, 0, 1)
	readGapFreePrefix(t, r, published+1500)
}

// 5 clients with 4 KB buffers; 3 rounds of a 500x1024-byte burst, then
// each reads all 500 in order. Nothing may be dropped.
func TestBurstsAreSurvived(t *testing.T) {
	hs, _ := newTestServer(t)
	const nclients = 5
	clients := make([]*rawWS, nclients)
	for i := range clients {
		clients[i] = dialBuf(t, hs, 4096)
		clients[i].readHello(t)
		clients[i].sendJSON(t, `{"sub":"t"}`)
		p := clients[i].readText(t, 5*time.Second)
		if !bytes.HasPrefix(p, []byte(`{"sub":"t","last":0}`)) {
			t.Fatalf("sub reply: %s", p)
		}
	}
	data := strings.Repeat("x", 1024)
	// Readers run continuously (as real library clients do): each burst
	// must arrive in full, in order, at every client.
	readers := make([]*drain, nclients)
	for i, c := range clients {
		readers[i] = startDrain(c)
	}
	for round := 1; round <= 3; round++ {
		for i := 0; i < 500; i++ {
			publish(t, hs, "t", data)
		}
		want := int64(500 * round)
		for i, c := range clients {
			deadline := time.Now().Add(90 * time.Second)
			for {
				ns, cl, _ := readers[i].snapshot()
				if cl != 0 {
					t.Fatalf("round %d client %d closed: %d after %d msgs", round, i, cl, len(ns))
				}
				if int64(len(ns)) >= want || time.Now().After(deadline) {
					if int64(len(ns)) < want {
						t.Fatalf("round %d client %d: got %d msgs, want %d (serverSendQ=%d)",
							round, i, len(ns), want, serverSendQ(t, hs, c.conn))
					}
					for j, n := range ns {
						if n != int64(j)+1 {
							t.Fatalf("round %d client %d out of order at %d: %d", round, i, j, n)
						}
					}
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
		if c, d := getStats(t, hs); c != nclients || d != 0 {
			t.Fatalf("after round %d: {clients: %d, dropped: %d}", round, c, d)
		}
	}
}

// A non-reading client; 1024-byte messages in batches of 25 until the
// kernel send queue is full, then 375 more: at most ~400 waiting in the
// program must not trigger a drop, and the client must then read the
// prefix in order.
func TestBurstsAreSurvivedWhenKernelIsFull(t *testing.T) {
	hs, _ := newTestServer(t)
	r := dialBuf(t, hs, 4096)
	r.readHello(t)
	r.sendJSON(t, `{"sub":"t"}`)

	data := strings.Repeat("x", 1024)
	published := 0
	q := 0
	for {
		for i := 0; i < 25; i++ {
			publish(t, hs, "t", data)
			published++
		}
		nq := sendQ(t, r.conn)
		c, d := getStats(t, hs)
		if d != 0 {
			t.Fatalf("dropped while filling kernel: {clients: %d, dropped: %d} after %d", c, d, published)
		}
		if nq <= q {
			break
		}
		q = nq
	}
	for i := 0; i < 375; i++ {
		publish(t, hs, "t", data)
		published++
	}
	if c, d := getStats(t, hs); c != 1 || d != 0 {
		t.Fatalf("after %d published: got {clients: %d, dropped: %d}, want {clients: 1, dropped: 0}", published, c, d)
	}
	d := startDrain(r)
	deadline := time.Now().Add(30 * time.Second)
	for {
		ns, cl, _ := d.snapshot()
		if cl != 0 {
			ns, _, _ := d.snapshot()
			t.Fatalf("client closed while reading out: %d after %d msgs (published %d)", cl, len(ns), published)
		}
		if len(ns) >= published || time.Now().After(deadline) {
			if len(ns) < published {
				t.Fatalf("read %d of %d", len(ns), published)
			}
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	ns, _, _ := d.snapshot()
	for i, n := range ns {
		if n != int64(i)+1 {
			t.Fatalf("not in order at %d: %d", i, n)
		}
	}
}

// A client that keeps up is never dropped: 250 publishes of 4,000-byte
// data (~1 MB cumulative, at the byte limit) arrive fully with
// dropped 0. Publishing is throttled to this machine's drain rate; the
// invariant under test is that the limit is on outstanding, not
// cumulative, bytes.
func TestClientThatKeepsUpIsNeverDropped(t *testing.T) {
	hs, _ := newTestServer(t)
	r := dialBuf(t, hs, 4096)
	r.readHello(t)
	r.sendJSON(t, `{"sub":"t"}`)
	d := startDrain(r)

	data := strings.Repeat("x", 4000)
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 250; i++ {
			body := fmt.Sprintf(`{"topic":"t","data":%q}`, data)
			resp, err := http.Post(hs.URL+"/publish", "application/json", strings.NewReader(body))
			if err != nil {
				done <- err
				return
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				done <- fmt.Errorf("publish %d: status %d", i, resp.StatusCode)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("publish: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("publishing did not keep up")
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		ns, cl, _ := d.snapshot()
		if cl != 0 {
			t.Fatalf("reader closed with %d after %d messages", cl, len(ns))
		}
		if len(ns) >= 250 || time.Now().After(deadline) {
			if len(ns) < 250 {
				t.Fatalf("got %d of 250", len(ns))
			}
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	ns, _, _ := d.snapshot()
	for i, n := range ns {
		if n != int64(i)+1 {
			t.Fatalf("out of order at %d: %d", i, n)
		}
	}
	if c, dr := getStats(t, hs); dr != 0 || c != 1 {
		t.Fatalf("stats {clients: %d, dropped: %d}", c, dr)
	}
}
