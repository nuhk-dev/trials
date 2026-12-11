package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHelloMatchesHub(t *testing.T) {
	h, url := newTestServer(t)
	c := mustDialWS(t, url)
	if e := c.readHello(); e != h.e {
		t.Fatalf("hello = %q, want %q", e, h.e)
	}
}

func TestInvalidUpgrade400(t *testing.T) {
	_, url := newTestServer(t)
	bad := []string{
		"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 13\r\n\r\n",
		"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nSec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 13\r\n\r\n",
		"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n",
		"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 8\r\n\r\n",
	}
	for i, r := range bad {
		if got := rawHTTPStatus(t, url, r); got != 400 {
			t.Errorf("bad upgrade %d -> %d, want 400", i, got)
		}
	}
}

func TestSubFromLastThenLive(t *testing.T) {
	_, url := newTestServer(t)
	publish(t, url, "t", "one")
	publish(t, url, "t", "two")
	c := mustDialWS(t, url)
	c.readHello()
	if last := c.sub("t"); last != 2 {
		t.Fatalf("last = %d, want 2", last)
	}
	if err := c.expectNoMessage(200 * time.Millisecond); err != nil {
		t.Fatalf("messages below last arrived: %v", err)
	}
	publish(t, url, "t", "three")
	n, d := c.readMsg("t")
	if n != 3 || d != "three" {
		t.Fatalf("got %d/%s", n, d)
	}
}

func TestResubNoDupNoGap(t *testing.T) {
	_, url := newTestServer(t)
	c := mustDialWS(t, url)
	c.readHello()
	if last := c.sub("t"); last != 0 {
		t.Fatalf("first last = %d", last)
	}
	publish(t, url, "t", "1")
	publish(t, url, "t", "2")
	if n, _ := c.readMsg("t"); n != 1 {
		t.Fatalf("want 1 got %d", n)
	}
	if n, _ := c.readMsg("t"); n != 2 {
		t.Fatalf("want 2 got %d", n)
	}
	if last := c.sub("t"); last != 2 {
		t.Fatalf("resub last = %d", last)
	}
	if err := c.expectNoMessage(200 * time.Millisecond); err != nil {
		t.Fatalf("resub replayed: %v", err)
	}
	publish(t, url, "t", "3")
	if n, _ := c.readMsg("t"); n != 3 {
		t.Fatalf("want 3 got %d", n)
	}
}

func TestUnsub(t *testing.T) {
	_, url := newTestServer(t)
	c := mustDialWS(t, url)
	c.readHello()
	c.sub("t")
	publish(t, url, "t", "1")
	c.readMsg("t")
	c.sendJSON(map[string]string{"unsub": "t"})
	var ack struct {
		Unsub string `json:"unsub"`
	}
	line := c.readMessage()
	if err := json.Unmarshal([]byte(line), &ack); err != nil || ack.Unsub != "t" {
		t.Fatalf("unsub ack = %s", line)
	}
	publish(t, url, "t", "2")
	if err := c.expectNoMessage(300 * time.Millisecond); err != nil {
		t.Fatalf("got message after unsub: %v", err)
	}
	// unsub again, and a never-subscribed topic: still answered
	c.sendJSON(map[string]string{"unsub": "t"})
	line = c.readMessage()
	if err := json.Unmarshal([]byte(line), &ack); err != nil || ack.Unsub != "t" {
		t.Fatalf("repeat unsub ack = %s", line)
	}
	c.sendJSON(map[string]string{"unsub": "never"})
	line = c.readMessage()
	if err := json.Unmarshal([]byte(line), &ack); err != nil || ack.Unsub != "never" {
		t.Fatalf("never-subscribed unsub ack = %s", line)
	}
}

func TestSubRacesPublishers(t *testing.T) {
	_, url := newTestServer(t)
	const total = 150
	var wg sync.WaitGroup
	for i := 1; i <= total; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			publish(t, url, "race", fmt.Sprintf("%d", i))
		}(i)
	}
	c := mustDialWS(t, url)
	c.readHello()
	last := c.sub("race")
	got := 0
	for n := last + 1; n <= total; n++ {
		c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		line := c.readMessage()
		var m struct {
			Topic string `json:"topic"`
			N     uint64 `json:"n"`
		}
		if err := json.Unmarshal([]byte(line), &m); err != nil || m.Topic != "race" {
			t.Fatalf("expected race msg, got %s", line)
		}
		if m.N != n {
			t.Fatalf("want n=%d got %d (last=%d)", n, m.N, last)
		}
		got++
	}
	wg.Wait()
	if got != total-int(last) {
		t.Fatalf("got %d want %d", got, total-int(last))
	}
}

func TestMalformedCloses1008(t *testing.T) {
	cases := []string{
		`{"foo":"x"}`,
		`{}`,
		`[1]`,
		`"str"`,
		`{"sub":1}`,
		`{"sub":"a","unsub":"b"}`,
		`{"sub":"BAD"}`,
		`{"sub":""}`,
		`{"Unsub":"a"}`,
		`not json`,
	}
	for i, body := range cases {
		_, url := newTestServer(t)
		c := mustDialWS(t, url)
		c.readHello()
		c.sendText(body)
		if code := c.readClose(); code != 1008 {
			t.Errorf("case %d %q -> close %d, want 1008", i, body, code)
		}
	}
}

func TestTopicLimit1008(t *testing.T) {
	_, url := newTestServer(t)
	c := mustDialWS(t, url)
	c.readHello()
	for i := 0; i < 200; i++ {
		c.sendJSON(map[string]string{"sub": fmt.Sprintf("t%d", i)})
	}
	for i := 0; i < 200; i++ {
		line := c.readMessage()
		if !strings.Contains(line, `"sub"`) {
			t.Fatalf("want 200 acks, got %s", line)
		}
	}
	c.sendJSON(map[string]string{"sub": "t200"})
	if code := c.readClose(); code != 1008 {
		t.Fatalf("201st topic -> close %d, want 1008", code)
	}
}

func TestProtocolErrors(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
		want int
	}{
		{"unmasked", buildFrame(true, 0x1, 0, false, -1, []byte(`{}`), testKey), 1002},
		{"reserved", buildFrame(true, 0x1, 4, true, -1, []byte(`{}`), testKey), 1002},
		{"unknown opcode", buildFrame(true, 0x3, 0, true, -1, []byte(`x`), testKey), 1002},
		{"big control", buildFrame(true, 0x9, 0, true, 200, make([]byte, 200), testKey), 1002},
		{"fragmented close", buildFrame(false, 0x8, 0, true, -1, []byte{0x03, 0xE8}, testKey), 1002},
		{"binary", buildFrame(true, 0x2, 0, true, -1, []byte{1, 2}, testKey), 1003},
		{"oversize", buildFrame(true, 0x1, 0, true, 5000, nil, testKey), 1009},
		{"bad utf8", buildFrame(true, 0x1, 0, true, -1, []byte{0xff, 0xfe, 0x01}, testKey), 1007},
	}
	for _, c := range cases {
		if c.want == 0 {
			continue
		}
		t.Run(c.name, func(t *testing.T) {
			_, url := newTestServer(t)
			tc := mustDialWS(t, url)
			tc.readHello()
			tc.writeRaw(c.raw)
			if code := tc.readClose(); code != c.want {
				t.Fatalf("close = %d, want %d", code, c.want)
			}
		})
	}
}

func TestOversizeFragmented(t *testing.T) {
	_, url := newTestServer(t)
	c := mustDialWS(t, url)
	c.readHello()
	c.writeRaw(buildFrame(false, 0x1, 0, true, -1, make([]byte, 3000), testKey))
	c.writeRaw(buildFrame(false, 0x0, 0, true, -1, make([]byte, 1100), testKey))
	if code := c.readClose(); code != 1009 {
		t.Fatalf("close = %d, want 1009", code)
	}
}

func TestPingPongAndFragmented(t *testing.T) {
	_, url := newTestServer(t)
	c := mustDialWS(t, url)
	c.readHello()
	// server pings at least every 3 s
	start := time.Now()
	for {
		_, op, p := c.readFrame()
		if op == 0x9 {
			if time.Since(start) > 3*time.Second {
				t.Fatalf("first ping took %v", time.Since(start))
			}
			// answer with same payload, check echo of our own ping later
			c.writeRaw(buildFrame(true, 0xA, 0, true, -1, p, testKey))
			break
		}
	}
	// fragmented client message with a control frame between pieces
	c.writeRaw(buildFrame(false, 0x1, 0, true, -1, []byte(`{"su`), testKey))
	c.writeRaw(buildFrame(true, 0x9, 0, true, -1, []byte("hi"), testKey))
	// server must pong the same payload (its own periodic pings may pass by)
	for {
		_, op, p := c.readFrame()
		switch op {
		case 0x9:
			c.writeRaw(buildFrame(true, 0xA, 0, true, -1, p, testKey))
		case 0xA:
			if string(p) == "hi" {
				c.writeRaw(buildFrame(true, 0x0, 0, true, -1, []byte(`b":"frag"}`), testKey))
				if last := c.subAck("frag"); last != 0 {
					t.Fatalf("last = %d", last)
				}
				return
			}
		default:
			t.Fatalf("unexpected op %x while waiting for pong", op)
		}
	}
}

func TestCloseAnsweredWithClose(t *testing.T) {
	_, url := newTestServer(t)
	c := mustDialWS(t, url)
	c.readHello()
	c.writeRaw(buildFrame(true, 0x8, 0, true, -1, []byte{0x03, 0xE8}, testKey)) // 1000
	if code := c.readClose(); code != 1000 {
		t.Fatalf("echo close = %d, want 1000", code)
	}
}

func TestStatsClients(t *testing.T) {
	_, url := newTestServer(t)
	a := mustDialWS(t, url)
	a.readHello()
	if cl, _ := statsOf(t, url); cl != 1 {
		t.Fatalf("clients = %d", cl)
	}
	b := mustDialWS(t, url)
	b.readHello()
	if cl, _ := statsOf(t, url); cl != 2 {
		t.Fatalf("clients = %d", cl)
	}
	b.conn.Close()
	// EOF should drop the count instantly; the server's 10 s read-idle is
	// the backstop, so allow a generous window on a loaded machine.
	for i := 0; i < 300; i++ {
		if cl, _ := statsOf(t, url); cl == 1 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("client count never dropped")
}

func TestDeliveryOrderTwoClients(t *testing.T) {
	_, url := newTestServer(t)
	a := mustDialWS(t, url)
	a.readHello()
	a.sub("t")
	b := mustDialWS(t, url)
	b.readHello()
	b.sub("t")
	for i := 1; i <= 50; i++ {
		publish(t, url, "t", fmt.Sprintf("m%d", i))
	}
	for i := 1; i <= 50; i++ {
		if n, _ := a.readMsg("t"); n != uint64(i) {
			t.Fatalf("A want %d got %d", i, n)
		}
		if n, _ := b.readMsg("t"); n != uint64(i) {
			t.Fatalf("B want %d got %d", i, n)
		}
	}
}

func TestSlowClientDroppedOthersFine(t *testing.T) {
	_, url := newTestServer(t)
	dead := mustDialWS(t, url)
	dead.readHello()
	dead.sub("t") // reads hello+ack, never reads again
	fast := mustDialWS(t, url)
	fast.readHello()
	fast.sub("t")
	const count = 1500
	const size = 8192
	payload := strings.Repeat("x", size)
	var wg sync.WaitGroup
	var readerErr string
	wg.Add(1)
	go func() { // fast client keeps up while the dead one fills up
		defer wg.Done()
		for i := 1; i <= count; i++ {
			t0 := time.Now()
			line := fast.readMessage()
			var m struct {
				Topic string `json:"topic"`
				N     uint64 `json:"n"`
			}
			if err := json.Unmarshal([]byte(line), &m); err != nil || m.N != uint64(i) {
				readerErr = fmt.Sprintf("want %d got %s", i, line)
				return
			}
			if time.Since(t0) > time.Second {
				readerErr = fmt.Sprintf("fast client delayed %v by slow one", time.Since(t0))
				return
			}
		}
	}()
	for i := 1; i <= count; i++ {
		publish(t, url, "t", payload)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, d := statsOf(t, url)
		if d >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slow client never dropped")
		}
		time.Sleep(50 * time.Millisecond)
	}
	wg.Wait()
	if readerErr != "" {
		t.Fatal(readerErr)
	}
	dead.readCloseOrEOF() // abrupt close is acceptable too
}

func TestShutdownCloses1001(t *testing.T) {
	h, url := newTestServer(t)
	c := mustDialWS(t, url)
	c.readHello()
	done := make(chan struct{})
	go func() {
		h.shutdownAll()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("shutdownAll took > 3s")
	}
	if code := c.readClose(); code != 1001 {
		t.Fatalf("shutdown close = %d, want 1001", code)
	}
	if cl, _ := statsOf(t, url); cl != 0 {
		t.Fatalf("clients after shutdown = %d", cl)
	}
}
