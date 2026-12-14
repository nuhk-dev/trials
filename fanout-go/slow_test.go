package main

import (
	"bufio"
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// dialRawSmall dials /ws and shrinks the client socket's receive buffer
// to ~4 KB. Such a client fills its kernel receive queue in a few
// messages, so the rest piles up in the kernel send queue and in the
// server's own queue.
func dialRawSmall(t *testing.T, hs *httptest.Server) *rawWS {
	t.Helper()
	addr := strings.TrimPrefix(hs.URL, "http://")
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		if err := tc.SetReadBuffer(4096); err != nil {
			t.Fatal(err)
		}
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

// portOf extracts the port from a /proc/net/tcp "ADDR:PORT" hex pair.
func portOf(hexaddr string) int {
	i := strings.LastIndex(hexaddr, ":")
	if i < 0 {
		return -1
	}
	p, err := strconv.ParseInt(hexaddr[i+1:], 16, 64)
	if err != nil {
		return -1
	}
	return int(p)
}

// sndqBytes sums the tx_queue field (bytes queued for sending, the
// kernel send queue) of server sockets connected to clientPort.
func sndqBytes(t *testing.T, clientPort int) int64 {
	t.Helper()
	b, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		t.Fatalf("read /proc/net/tcp: %v", err)
	}
	var total int64
	for _, line := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 4 || portOf(f[2]) != clientPort {
			continue
		}
		pair := strings.SplitN(f[3], ":", 2)
		if len(pair) != 2 {
			continue
		}
		if tx, err := strconv.ParseInt(pair[0], 16, 64); err == nil {
			total += tx
		}
	}
	return total
}

// fillKernel publishes in batches of batch messages until the client's
// kernel send queue stops growing: the kernel is full and the server's
// writer for that client is wedged in the socket. It returns the number
// of rounds published and the final queue size.
func fillKernel(t *testing.T, hs *httptest.Server, r *rawWS, topic, data string, batch, maxRounds int) (int, int64) {
	t.Helper()
	port := r.conn.LocalAddr().(*net.TCPAddr).Port
	prev, stable := int64(-1), 0
	for round := 1; round <= maxRounds; round++ {
		for j := 0; j < batch; j++ {
			publish(t, hs, topic, data)
		}
		time.Sleep(8 * time.Millisecond) // let the writer drain into the kernel
		q := sndqBytes(t, port)
		if q == prev {
			if stable++; stable >= 2 {
				return round, q
			}
		} else {
			stable = 0
		}
		prev = q
	}
	return maxRounds, prev
}

// drainRaw reads frames until the TCP connection ends or d elapses,
// answering pings. It collects topic message numbers, and notes whether
// the connection ended with a close frame, EOF, or a reset.
type drainResult struct {
	seq    []int64
	closed bool // saw a close frame
	eof    bool // TCP stream ended cleanly
	reset  bool // connection reset
}

// endKind classifies how a read attempt ended.
type endKind int

const (
	endMsg     endKind = iota // a text message arrived (returned in wsMsg)
	endClose                  // a close frame arrived
	endEOF                    // TCP stream ended cleanly
	endReset                  // TCP connection reset
	endTimeout                // deadline passed, stream still open
)

// readMsgRaw reads one complete (possibly fragmented) text message,
// answering pings along the way.
func readMsgRaw(t *testing.T, r *rawWS, d time.Duration) (wsMsg, endKind) {
	t.Helper()
	end := time.Now().Add(d)
	var frag []byte
	for {
		left := time.Until(end)
		if left <= 0 {
			return wsMsg{}, endTimeout
		}
		fin, op, p, err := r.tryRead(left)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return wsMsg{}, endTimeout
			}
			if err == io.EOF {
				return wsMsg{}, endEOF
			}
			return wsMsg{}, endReset
		}
		switch op {
		case 0x1, 0x0:
			frag = append(frag, p...)
			if fin != 0 {
				var m wsMsg
				json.Unmarshal(frag, &m)
				frag = nil
				return m, endMsg
			}
		case 0x9: // answer pings best-effort; the client may be gone
			r.conn.SetWriteDeadline(time.Now().Add(time.Second))
			r.conn.Write(mkFrame(0xA, true, true, false, p))
		case 0x8:
			return wsMsg{}, endClose
		}
	}
}

func drainRaw(t *testing.T, r *rawWS, d time.Duration) drainResult {
	t.Helper()
	var res drainResult
	end := time.Now().Add(d)
	for {
		left := time.Until(end)
		if left <= 0 {
			return res
		}
		m, k := readMsgRaw(t, r, left)
		switch k {
		case endTimeout:
			return res
		case endEOF, endReset:
			res.eof, res.reset = k == endEOF, k == endReset
			return res
		case endClose:
			res.closed = true
			// after a close frame the TCP connection must end
			_, k2 := readMsgRaw(t, r, 3*time.Second)
			res.eof, res.reset = k2 == endEOF, k2 == endReset
			return res
		case endMsg:
			if m.Topic != "" {
				res.seq = append(res.seq, m.N)
			}
		}
	}
}

// checkGapFreePrefix asserts seq is 1,2,...,k with k < limit.
func checkGapFreePrefix(t *testing.T, seq []int64, limit int64) {
	t.Helper()
	if len(seq) == 0 {
		t.Fatalf("client read no messages")
	}
	for i, n := range seq {
		if n != int64(i)+1 {
			t.Fatalf("not a gap-free prefix: index %d has n=%d (seq len %d)", i, n, len(seq))
		}
	}
	if int64(len(seq)) >= limit {
		t.Fatalf("prefix %d not below %d", len(seq), limit)
	}
}

// TestSlowByBytesIsClosed mirrors the rule: >1 MiB of data waiting for
// one client closes it (1013 if it can be told, by breaking the
// connection if not) within 2 s, while a client that keeps reading is
// untouched.
func TestSlowByBytesIsClosed(t *testing.T) {
	hs, _ := newTestServer(t)
	r := dialRawSmall(t, hs)
	r.readHello(t)
	r.sendJSON(t, `{"sub":"t"}`)
	expectSubReplyRaw(t, r, "t", 0)

	reader := dial(t, hs)
	send(t, reader, `{"sub":"t"}`)
	expectSubReply(t, reader, "t", 0)

	var readerGot int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for n := int64(1); n <= 700; n++ {
			m, err := readMsg(t, reader, 10*time.Second)
			if err != nil {
				t.Errorf("reader: msg %d: %v", n, err)
				return
			}
			if m.N != n {
				t.Errorf("reader: got %+v want n=%d", m, n)
				return
			}
			atomic.StoreInt64(&readerGot, n)
		}
	}()

	data := strings.Repeat("w", 16000)
	for i := 0; i < 700; i++ {
		publish(t, hs, "t", data)
	}

	// Within 3 s the stats are exactly {clients:1, dropped:1}.
	deadline := time.Now().Add(3 * time.Second)
	var c, d int64
	for {
		c, d = getStats(t, hs)
		if (c == 1 && d == 1) || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if c != 1 || d != 1 {
		t.Fatalf("stats: got {clients:%d,dropped:%d} want {clients:1,dropped:1}", c, d)
	}
	<-done
	if atomic.LoadInt64(&readerGot) != 700 {
		t.Fatalf("reading client got %d of 700", readerGot)
	}

	// The slow client now reads: a gap-free prefix 1..k, k < 700, then
	// it is closed and the TCP connection really ends.
	res := drainRaw(t, r, 5*time.Second)
	checkGapFreePrefix(t, res.seq, 700)
	if !res.eof && !res.reset {
		sq := sndqBytes(t, r.conn.LocalAddr().(*net.TCPAddr).Port)
		cl, dr := getStats(t, hs)
		t.Fatalf("TCP connection did not end (closed=%v eof=%v reset=%v seqLen=%d sndq=%d stats {clients:%d,dropped:%d})",
			res.closed, res.eof, res.reset, len(res.seq), sq, cl, dr)
	}
}

// TestSlowByCountIsClosed mirrors the rule: a client whose kernel queue
// is full is closed by the 1000-message limit alone, with <1 MiB of
// data waiting.
func TestSlowByCountIsClosed(t *testing.T) {
	hs, _ := newTestServer(t)
	r := dialRawSmall(t, hs)
	r.readHello(t)
	r.sendJSON(t, `{"sub":"t"}`)
	expectSubReplyRaw(t, r, "t", 0)

	data := strings.Repeat("z", 200)
	rounds, fq := fillKernel(t, hs, r, "t", data, 25, 1000)
	if c, d := getStats(t, hs); d != 0 {
		t.Fatalf("closed before the kernel filled: {clients:%d,dropped:%d} (fill %d rounds, sndq %d)", c, d, rounds, fq)
	}

	// 1500 more 200-byte messages (~300 KB, under the byte limit): the
	// count limit closes the client within 3 s.
	for i := 0; i < 1500; i++ {
		publish(t, hs, "t", data)
	}
	deadline := time.Now().Add(3 * time.Second)
	var d int64
	for {
		_, d = getStats(t, hs)
		if d >= 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if d != 1 {
		c, _ := getStats(t, hs)
		t.Fatalf("dropped=%d want 1 (closed by count alone): fill %d rounds sndq %d stats {clients:%d,dropped:%d} published %d",
			d, rounds, fq, c, d, rounds*25+1500)
	}
	res := drainRaw(t, r, 5*time.Second)
	checkGapFreePrefix(t, res.seq, 25001)
}

// TestBurstsSurvive mirrors the rule: bursts of 500 messages of 1 KB
// survive for clients with small buffers; stats end at {5, 0}.
func TestBurstsSurvive(t *testing.T) {
	hs, _ := newTestServer(t)
	conns := make([]*websocket.Conn, 5)
	for i := range conns {
		c := dial(t, hs)
		if tc, ok := c.NetConn().(*net.TCPConn); ok {
			if err := tc.SetReadBuffer(4096); err != nil {
				t.Fatal(err)
			}
		}
		send(t, c, `{"sub":"t"}`)
		expectSubReply(t, c, "t", 0)
		conns[i] = c
	}

	data := strings.Repeat("b", 1024)
	for round := 1; round <= 3; round++ {
		for n := 0; n < 500; n++ {
			publish(t, hs, "t", data)
		}
		for ci, c := range conns {
			for n := int64(round-1)*500 + 1; n <= int64(round)*500; n++ {
				m, err := readMsg(t, c, 10*time.Second)
				if err != nil {
					var sq []int64
					for _, cc := range conns {
						sq = append(sq, sndqBytes(t, cc.NetConn().LocalAddr().(*net.TCPAddr).Port))
					}
					cl, dr := getStats(t, hs)
					t.Fatalf("round %d client %d msg %d: %v (stats {clients:%d,dropped:%d}, sndq per client %v)",
						round, ci, n, err, cl, dr, sq)
				}
				if m.N != n {
					t.Fatalf("round %d client %d: got %+v want n=%d", round, ci, m, n)
				}
			}
		}
	}
	if c, d := getStats(t, hs); c != 5 || d != 0 {
		t.Fatalf("after bursts: {clients:%d,dropped:%d} want {clients:5,dropped:0}", c, d)
	}
}

// TestBurstsSurviveWhenKernelFull mirrors the rule: with the kernel send
// queue full, at most ~475 messages waiting in the program must not
// trigger a drop, and the client then reads 1..n in order.
func TestBurstsSurviveWhenKernelFull(t *testing.T) {
	hs, _ := newTestServer(t)
	r := dialRawSmall(t, hs)
	r.readHello(t)
	r.sendJSON(t, `{"sub":"t"}`)
	expectSubReplyRaw(t, r, "t", 0)

	data := strings.Repeat("q", 1024)
	rounds, fq := fillKernel(t, hs, r, "t", data, 25, 250) // > 4 MB published
	for i := 0; i < 375; i++ {
		publish(t, hs, "t", data)
	}
	if c, d := getStats(t, hs); c != 1 || d != 0 {
		t.Fatalf("after at most ~475 waiting: got {clients:%d,dropped:%d} want {clients:1,dropped:0} (fill %d rounds sndq %d published %d)",
			c, d, rounds, fq, rounds*25+375)
	}

	res := drainRaw(t, r, 5*time.Second)
	if res.eof || res.reset || res.closed {
		t.Fatalf("connection ended: eof=%v reset=%v closed=%v", res.eof, res.reset, res.closed)
	}
	checkGapFreePrefix(t, res.seq, 1<<60) // no gap; connection alive

	// the client is still subscribed and alive
	publish(t, hs, "t", "tail")
	m, k := readMsgRaw(t, r, 5*time.Second)
	if k != endMsg {
		t.Fatalf("tail read: kind %d", k)
	}
	if m.Topic != "t" || m.Data != "tail" {
		t.Fatalf("after full kernel: %+v", m)
	}
}

// TestKeepUpClientNeverDropped mirrors the rule: one reading client
// receives 3000 messages of 4000 bytes within 10 s, dropped stays 0.
func TestKeepUpClientNeverDropped(t *testing.T) {
	hs, _ := newTestServer(t)
	conn := dial(t, hs)
	send(t, conn, `{"sub":"t"}`)
	expectSubReply(t, conn, "t", 0)

	var mu sync.Mutex
	var got int64
	var bad string
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			m, err := readMsg(t, conn, 10*time.Second)
			if err != nil {
				mu.Lock()
				bad = err.Error()
				mu.Unlock()
				return
			}
			if m.Topic == "t" {
				mu.Lock()
				got++
				if m.N != got {
					bad = fmt.Sprintf("got %+v want n=%d", m, got)
				}
				mu.Unlock()
				if got == 3000 {
					return
				}
			}
		}
	}()

	data := strings.Repeat("d", 4000)
	deadline := time.Now().Add(10 * time.Second)
	for i := 0; i < 3000; i++ {
		publish(t, hs, "t", data)
		if time.Now().After(deadline) {
			break
		}
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("reader timed out")
	}
	mu.Lock()
	g, badmsg := got, bad
	mu.Unlock()
	if g != 3000 {
		t.Fatalf("reader got %d of 3000 (%s)", g, badmsg)
	}
	if _, d := getStats(t, hs); d != 0 {
		t.Fatalf("dropped=%d want 0", d)
	}
}

// TestPythonStyleClientRequests sends requests exactly as a standard
// client library writes them: a JSON body as Python json.dumps writes
// it (spaces after ':' and ','), normal headers, and the same on the
// WebSocket control messages.
func TestPythonStyleClientRequests(t *testing.T) {
	hs, _ := newTestServer(t)

	// json.dumps({"topic": "py", "data": "hello, world"})
	body := `{"topic": "py", "data": "hello, world"}`
	req, err := http.NewRequest(http.MethodPost, hs.URL+"/publish", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("User-Agent", "Python/3.12 aiohttp/3.10.5")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("python-style publish: status %d", resp.StatusCode)
	}
	var out struct {
		N int64 `json:"n"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.N != 1 {
		t.Fatalf("python-style publish: %+v %v", out, err)
	}

	r := rawDial(t, hs)
	r.readHello(t)
	// json.dumps({"sub": "py"})
	r.sendJSON(t, `{"sub": "py"}`)
	expectSubReplyRaw(t, r, "py", 1)
	if n := publish(t, hs, "py", "x"); n != 2 {
		t.Fatalf("publish: %d", n)
	}
	m := parseWSMsg(t, r.readText(t, 5*time.Second))
	if m.Topic != "py" || m.N != 2 || m.Data != "x" {
		t.Fatalf("message after python-style sub: %+v", m)
	}
	// json.dumps({"unsub": "py"})
	r.sendJSON(t, `{"unsub": "py"}`)
	m = parseWSMsg(t, r.readText(t, 5*time.Second))
	if m.Unsub == nil || *m.Unsub != "py" {
		t.Fatalf("unsub reply: %+v", m)
	}
}
