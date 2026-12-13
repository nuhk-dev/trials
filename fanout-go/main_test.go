package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func newTestServer(t *testing.T) (*httptest.Server, *server) {
	t.Helper()
	s := newServer()
	hs := httptest.NewServer(s.routes())
	t.Cleanup(hs.Close)
	return hs, s
}

func wsURL(hs *httptest.Server) string {
	return "ws" + strings.TrimPrefix(hs.URL, "http")
}

func publish(t *testing.T, hs *httptest.Server, topic, data string) int64 {
	t.Helper()
	body := fmt.Sprintf(`{"topic":%q,"data":%q}`, topic, data)
	resp, err := http.Post(hs.URL+"/publish", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("publish %s: status %d", topic, resp.StatusCode)
	}
	var out struct {
		N int64 `json:"n"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("publish decode: %v", err)
	}
	return out.N
}

func postStatus(t *testing.T, hs *httptest.Server, body string) int {
	t.Helper()
	resp, err := http.Post(hs.URL+"/publish", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func getStats(t *testing.T, hs *httptest.Server) (int64, int64) {
	t.Helper()
	resp, err := http.Get(hs.URL + "/stats")
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stats: status %d", resp.StatusCode)
	}
	var out struct {
		Clients int64 `json:"clients"`
		Dropped int64 `json:"dropped"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("stats decode: %v", err)
	}
	return out.Clients, out.Dropped
}

// --- HTTP surface ---

func TestPublishSequences(t *testing.T) {
	hs, _ := newTestServer(t)
	for i, want := range []int64{1, 2, 1, 3, 2} {
		topics := []string{"a", "a", "b", "a", "b"}
		if n := publish(t, hs, topics[i], "x"); n != want {
			t.Fatalf("publish %s #%d: n=%d want %d", topics[i], i, n, want)
		}
	}
}

func TestPublishValidation(t *testing.T) {
	hs, _ := newTestServer(t)
	cases := []struct {
		body string
		want int
	}{
		{`{}`, 400},
		{`{"topic":"a"}`, 400},
		{`{"data":"x"}`, 400},
		{`{"topic":"A","data":"x"}`, 400},
		{`{"topic":"","data":"x"}`, 400},
		{`{"topic":"a_b","data":"x"}`, 400},
		{`{"topic":"` + strings.Repeat("a", 61) + `","data":"x"}`, 400},
		{`{"topic":"a b","data":"x"}`, 400},
		{`{"topic":"a","data":"x","extra":1}`, 400},
		{`{"topic":"a","data":1}`, 400},
		{`not json`, 400},
		{``, 400},
		{`{"topic":"a","data":"x"}{}`, 400},
		{`{"topic":"a.b-c1","data":""}`, 200},
		{`{"topic":"a","data":"` + strings.Repeat("x", 16384) + `"}`, 200},
		{`{"topic":"a","data":"` + strings.Repeat("x", 16385) + `"}`, 413},
	}
	for i, c := range cases {
		if got := postStatus(t, hs, c.body); got != c.want {
			t.Errorf("case %d (%.40s): status %d want %d", i, c.body, got, c.want)
		}
	}
}

func TestMethodAndPath(t *testing.T) {
	hs, _ := newTestServer(t)
	checks := []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/publish", 405},
		{http.MethodPost, "/stats", 405},
		{http.MethodGet, "/nope", 404},
		{http.MethodPost, "/nope", 404},
		{http.MethodPost, "/publish/x", 404},
		{http.MethodGet, "/stats", 200},
		{http.MethodGet, "/ws", 400}, // GET without upgrade headers
	}
	for _, c := range checks {
		req, err := http.NewRequest(c.method, hs.URL+c.path, strings.NewReader(""))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", c.method, c.path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%s %s: status %d want %d", c.method, c.path, resp.StatusCode, c.want)
		}
	}
}

// --- WebSocket helpers shared by ws_test.go ---

// wsMsg decodes any server message.
type wsMsg struct {
	Topic string  `json:"topic"`
	N     int64   `json:"n"`
	Data  string  `json:"data"`
	Sub   *string `json:"sub"`
	Last  *int64  `json:"last"`
	Unsub *string `json:"unsub"`
	Hello string  `json:"hello"`
}

func dial(t *testing.T, hs *httptest.Server) *websocket.Conn {
	t.Helper()
	conn, _ := dialWithHello(t, hs)
	return conn
}

func dialWithHello(t *testing.T, hs *httptest.Server) (*websocket.Conn, string) {
	t.Helper()
	conn, _, err := websocket.DefaultDialer.Dial(wsURL(hs)+"/ws", nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	mt, p, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("hello read: %v", err)
	}
	if mt != websocket.TextMessage {
		t.Fatalf("hello not text: %d", mt)
	}
	var m map[string]any
	if err := json.Unmarshal(p, &m); err != nil {
		t.Fatalf("hello json: %v (%s)", err, p)
	}
	if len(m) != 1 {
		t.Fatalf("hello has extra keys: %s", p)
	}
	hello, ok := m["hello"].(string)
	if !ok || hello == "" {
		t.Fatalf("bad hello: %s", p)
	}
	return conn, hello
}

func send(t *testing.T, conn *websocket.Conn, v string) {
	t.Helper()
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, []byte(v)); err != nil {
		t.Fatalf("send: %v", err)
	}
}

func readMsg(t *testing.T, conn *websocket.Conn, d time.Duration) (*wsMsg, error) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(d))
	mt, p, err := conn.ReadMessage()
	if err != nil {
		return nil, err
	}
	if mt != websocket.TextMessage {
		t.Fatalf("server sent non-text frame %d: %q", mt, p)
	}
	var m wsMsg
	if err := json.Unmarshal(p, &m); err != nil {
		t.Fatalf("server sent bad json: %v (%s)", err, p)
	}
	return &m, nil
}

func expectSubReply(t *testing.T, conn *websocket.Conn, topic string, last int64) {
	t.Helper()
	m, err := readMsg(t, conn, 5*time.Second)
	if err != nil {
		t.Fatalf("sub reply: %v", err)
	}
	if m.Sub == nil || *m.Sub != topic || m.Last == nil || *m.Last != last {
		t.Fatalf("sub reply: got %+v want sub=%s last=%d", m, topic, last)
	}
}

func expectNothing(t *testing.T, conn *websocket.Conn, d time.Duration) {
	t.Helper()
	m, err := readMsg(t, conn, d)
	if err == nil {
		t.Fatalf("unexpected message: %+v", m)
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return
	}
	t.Fatalf("read error (not a timeout): %v", err)
}

func expectCloseCode(t *testing.T, conn *websocket.Conn, want int) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _, err := conn.ReadMessage()
	ce, ok := err.(*websocket.CloseError)
	if !ok {
		t.Fatalf("want close %d, got err %v", want, err)
	}
	if ce.Code != want {
		t.Fatalf("close code %d want %d (%s)", ce.Code, want, ce.Text)
	}
}

func TestHelloStablePerProcess(t *testing.T) {
	hs, _ := newTestServer(t)
	_, h1 := dialWithHello(t, hs)
	_, h2 := dialWithHello(t, hs)
	if h1 != h2 {
		t.Fatalf("hello changed within a process: %s vs %s", h1, h2)
	}
	hs2, _ := newTestServer(t)
	_, h3 := dialWithHello(t, hs2)
	if h1 == h3 {
		t.Fatalf("hello identical across processes: %s", h1)
	}
}

func TestStatsCounts(t *testing.T) {
	hs, _ := newTestServer(t)
	if c, d := getStats(t, hs); c != 0 || d != 0 {
		t.Fatalf("initial stats: %d %d", c, d)
	}
	c1 := dial(t, hs)
	_ = dial(t, hs)
	if c, _ := getStats(t, hs); c != 2 {
		t.Fatalf("clients=2 expected, got %d", c)
	}
	c1.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		c, _ := getStats(t, hs)
		if c == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("clients after close: %d", c)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
