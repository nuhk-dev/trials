package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func httpPost(hs *httptest.Server, data string) (int, error) {
	body := fmt.Sprintf(`{"topic":"t","data":%q}`, data)
	resp, err := http.Post(hs.URL+"/publish", "application/json", strings.NewReader(body))
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// Measure loopback throughput to a 4 KB-buffer client under scenarios
// that mix data and ping/pong, to find any coupling between the two.
func TestTCPProbePatterns(t *testing.T) {
	run := func(name string, pingPong bool) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			if tc, ok := c.(*net.TCPConn); ok {
				tc.SetWriteBuffer(16384)
			}
			buf := make([]byte, 1064)
			for i := 0; i < 400; i++ {
				if _, err := c.Write(buf); err != nil {
					return
				}
			}
		}()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if tc, ok := c.(*net.TCPConn); ok {
			tc.SetReadBuffer(4096)
		}
		start := time.Now()
		total := 0
		buf := make([]byte, 4096)
		if pingPong {
			// client answers a 6-byte "ping" with a 6-byte "pong"
			go func() {
				p := make([]byte, 6)
				for {
					n, err := c.Read(p)
					if err != nil || n == 0 {
						return
					}
					c.Write(p[:n])
				}
			}()
			go func() {
				q := make([]byte, 6)
				for {
					time.Sleep(2 * time.Second)
					if _, err := c.Write([]byte("ping!!")); err != nil {
						return
					}
					_ = q
				}
			}()
		}
		for {
			n, err := c.Read(buf)
			total += n
			if err != nil || total >= 400*1064 {
				break
			}
		}
		el := time.Since(start)
		t.Fatalf("probe %s: %d bytes in %v (%.2f MB/s)", name, total,
			el.Round(10*time.Millisecond), float64(total)/el.Seconds()/1e6)
	}
	run("data-only", false)
	run("data+pingpong", true)
}

// Test 3 scenario: 5 clients, burst of 500x1KB, read each fully.
func TestWSProbeBurst5(t *testing.T) {
	hs, _ := newTestServer(t)
	const nclients = 5
	clients := make([]*rawWS, nclients)
	for i := range clients {
		clients[i] = dialBuf(t, hs, 4096)
		clients[i].readHello(t)
		clients[i].sendJSON(t, `{"sub":"t"}`)
		clients[i].readText(t, 5*time.Second)
	}
	start := time.Now()
	data := strings.Repeat("x", 1024)
	go func() {
		for i := 0; i < 500; i++ {
			if _, err := httpPost(hs, data); err != nil {
				return
			}
		}
	}()
	for i, c := range clients {
		t0 := time.Now()
		n := 0
		for n < 500 {
			_, op, p, err := c.tryRead(15 * time.Second)
			if op == 0x9 {
				c.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				c.conn.Write(mkFrame(0xA, true, true, false, p))
				continue
			}
			if err != nil {
				t.Fatalf("client %d msg %d after %v: %v (burst done %v)", i, n, time.Since(t0), err, time.Since(start))
			}
			if op == 0x8 {
				t.Fatalf("client %d msg %d closed: %q", i, n, p)
			}
			n++
		}
		t.Fatalf("probe burst5: client %d read 500 in %v (total %v)", i, time.Since(t0), time.Since(start))
	}
}

// Raw WS: how fast does the server deliver 1 KB messages to a 4 KB
// client that drains continuously (and answers pings, as startDrain does)?
func TestWSProbeDeliveryRate(t *testing.T) {
	hs, _ := newTestServer(t)
	r := dialBuf(t, hs, 4096)
	r.readHello(t)
	r.sendJSON(t, `{"sub":"t"}`)
	d := startDrain(r)
	go func() {
		data := strings.Repeat("x", 1024)
		for i := 0; i < 400; i++ {
			if _, err := httpPost(hs, data); err != nil {
				return
			}
		}
		_ = 0
	}()
	_ = hs
	start := time.Now()
	for {
		ns, cl, _ := d.snapshot()
		if cl != 0 {
			t.Fatalf("closed: %d", cl)
		}
		if len(ns) >= 400 || time.Since(start) > 25*time.Second {
			el := time.Since(start)
			t.Fatalf("ws delivery: %d msgs in %v (%.2f MB/s)", len(ns),
				el.Round(10*time.Millisecond), float64(len(ns)*1064)/el.Seconds()/1e6)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
