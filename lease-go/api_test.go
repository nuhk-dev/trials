package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type testServer struct {
	srv   *httptest.Server
	st    *Store
	clk   *fakeClock
	dir   string
}

func newServer(t *testing.T) *testServer {
	t.Helper()
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	clk := &fakeClock{ms: time.Now().UnixMilli()}
	st.now = clk.get
	srv := httptest.NewServer(routes(st))
	t.Cleanup(func() { srv.Close(); st.Close() })
	return &testServer{srv: srv, st: st, clk: clk, dir: dir}
}

// post/get never call t.Fatal: they are used from goroutines (vet rule).
func (ts *testServer) post(path, body string) (int, map[string]any) {
	resp, err := ts.srv.Client().Post(ts.srv.URL+path, "application/json", strings.NewReader(body))
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	var v map[string]any
	json.NewDecoder(resp.Body).Decode(&v)
	return resp.StatusCode, v
}

func (ts *testServer) get(path string) int {
	resp, err := ts.srv.Client().Get(ts.srv.URL + path)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func TestAPIBasicFlow(t *testing.T) {
	ts := newServer(t)
	code, body := ts.post("/acquire", `{"camera":"c","holder":"h","ttl_ms":60000}`)
	if code != 200 {
		t.Fatalf("acquire: %d", code)
	}
	tok, _ := body["token"].(float64)
	if tok < 1 {
		t.Fatalf("bad token: %v", body["token"])
	}
	// Conflict, 409 {holder}.
	code, body = ts.post("/acquire", `{"camera":"c","holder":"x","ttl_ms":60000}`)
	if code != 409 || body["holder"] != "h" {
		t.Fatalf("conflict: %d %v", code, body)
	}
	// GET /lease
	resp, err := ts.srv.Client().Get(ts.srv.URL + "/lease?camera=c")
	if err != nil {
		t.Fatal(err)
	}
	var lv map[string]any
	json.NewDecoder(resp.Body).Decode(&lv)
	resp.Body.Close()
	if resp.StatusCode != 200 || lv["holder"] != "h" || lv["token"].(float64) != tok {
		t.Fatalf("lease: %d %v", resp.StatusCode, lv)
	}
	// Renew
	code, _ = ts.post("/renew", `{"camera":"c","holder":"h","token":`+jsonNum(tok)+`,"ttl_ms":60000}`)
	if code != 200 {
		t.Fatalf("renew: %d", code)
	}
	code, _ = ts.post("/renew", `{"camera":"c","holder":"h","token":99,"ttl_ms":60000}`)
	if code != 409 {
		t.Fatalf("renew stale token: %d", code)
	}
	// Write: newest token ever
	code, _ = ts.post("/write", `{"camera":"c","token":`+jsonNum(tok)+`,"seq":7}`)
	if code != 200 {
		t.Fatalf("write: %d", code)
	}
	// Release
	code, _ = ts.post("/release", `{"camera":"c","holder":"h","token":`+jsonNum(tok)+`}`)
	if code != 200 {
		t.Fatalf("release: %d", code)
	}
	if code := ts.get("/lease?camera=c"); code != 404 {
		t.Fatalf("lease after release: %d", code)
	}
	// Write still 200: token is the newest ever issued.
	code, _ = ts.post("/write", `{"camera":"c","token":`+jsonNum(tok)+`,"seq":8}`)
	if code != 200 {
		t.Fatalf("write after release: %d", code)
	}
	// Acquire again -> bigger token; old token loses write.
	code, body = ts.post("/acquire", `{"camera":"c","holder":"h2","ttl_ms":60000}`)
	tok2, _ := body["token"].(float64)
	if code != 200 || tok2 <= tok {
		t.Fatalf("second acquire: %d tok=%v", code, body["token"])
	}
	code, _ = ts.post("/write", `{"camera":"c","token":`+jsonNum(tok)+`,"seq":9}`)
	if code != 409 {
		t.Fatalf("write stale: %d", code)
	}
}

func jsonNum(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}

func TestAPIValidation(t *testing.T) {
	ts := newServer(t)
	bad := []string{
		`{}`,
		`{"camera":"","holder":"h","ttl_ms":60000}`,
		`{"camera":"c","holder":"","ttl_ms":60000}`,
		`{"camera":"` + strings.Repeat("x", 201) + `","holder":"h","ttl_ms":60000}`,
		`{"camera":"c","holder":"h","ttl_ms":0}`,
		`{"camera":"c","holder":"h","ttl_ms":86400001}`,
		`{"camera":"c","holder":"h","ttl_ms":1.5}`,
		`{"camera":"c","holder":"h","ttl_ms":"60"}`,
		`{"camera":"c","holder":"h"}`,
		`not json`,
	}
	for _, b := range bad {
		if code, _ := ts.post("/acquire", b); code != 400 {
			t.Errorf("acquire %q: got %d want 400", b, code)
		}
	}
	if code, _ := ts.post("/renew", `{"camera":"c","holder":"h","token":0,"ttl_ms":1}`); code != 400 {
		t.Errorf("renew token 0: %d", code)
	}
	if code, _ := ts.post("/write", `{"camera":"c","token":-5}`); code != 400 {
		t.Errorf("write token -5: %d", code)
	}
	if code := ts.get("/lease"); code != 400 {
		t.Errorf("lease no camera: %d", code)
	}
}

func TestAPIRouting(t *testing.T) {
	ts := newServer(t)
	if code := ts.get("/nope"); code != 404 {
		t.Errorf("unknown path: %d", code)
	}
	resp, _ := ts.srv.Client().Get(ts.srv.URL + "/acquire") // GET on POST-only
	resp.Body.Close()
	if resp.StatusCode != 405 {
		t.Errorf("GET /acquire: %d want 405", resp.StatusCode)
	}
	resp, _ = ts.srv.Client().Post(ts.srv.URL+"/lease", "application/json", strings.NewReader(`{}`))
	resp.Body.Close()
	if resp.StatusCode != 405 {
		t.Errorf("POST /lease: %d want 405", resp.StatusCode)
	}
}

func TestAPIBodyTooLarge(t *testing.T) {
	ts := newServer(t)
	big := `{"camera":"c","holder":"` + strings.Repeat("h", 70000) + `","ttl_ms":60}`
	code, _ := ts.post("/acquire", big)
	if code != 413 {
		t.Fatalf("oversize body: %d want 413", code)
	}
}

// A body of exactly 64 KiB is allowed; 64 KiB + 1 byte is 413.
// Padding rides in an unknown "pad" field (ignored by the service).
func TestAPIBodyLimit(t *testing.T) {
	ts := newServer(t)
	if code, _ := ts.post("/acquire", `{"camera":"c","holder":"h","ttl_ms":60000}`); code != 200 {
		t.Fatal(code)
	}
	head := `{"camera":"c","token":1,"pad":"`
	tail := `"}`
	pad := strings.Repeat("a", 65536-len(head)-len(tail))
	body := head + pad + tail
	if len(body) != 65536 {
		t.Fatalf("body len %d", len(body))
	}
	if code, _ := ts.post("/write", body); code != 200 {
		t.Fatalf("exactly 64KiB: %d", code)
	}
	if code, _ := ts.post("/write", body+"a"); code != 413 {
		t.Fatalf("64KiB+1: %d", code)
	}
}

// While one client is silent mid-request, the server answers others.
func TestSlowClientDoesNotBlock(t *testing.T) {
	ts := newServer(t)
	conn, err := net.Dial("tcp", strings.TrimPrefix(ts.srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("POST /acquire HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\npartial"))
	// Conn now waits mid-body; other clients must still be served.
	done := make(chan int, 1)
	go func() {
		code, _ := ts.post("/acquire", `{"camera":"c","holder":"h","ttl_ms":60000}`)
		done <- code
	}()
	select {
	case code := <-done:
		if code != 200 {
			t.Fatalf("other client: %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server blocked behind slow client")
	}
}

// Exactly one winner among simultaneous HTTP acquires.
func TestAPIConcurrentAcquire(t *testing.T) {
	ts := newServer(t)
	const n = 40
	var wg sync.WaitGroup
	var mu sync.Mutex
	var wins int
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			code, _ := ts.post("/acquire", `{"camera":"c","holder":"h`+jsonNum(float64(i))+`","ttl_ms":60000}`)
			if code == 200 {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("wins=%d want 1", wins)
	}
}

// Restart (reopen folder, new port via new server) keeps 200s durable.
func TestRestartDurability(t *testing.T) {
	ts := newServer(t)
	code, body := ts.post("/acquire", `{"camera":"c","holder":"h","ttl_ms":600000}`)
	if code != 200 {
		t.Fatal(code)
	}
	tok := body["token"]
	ts.srv.Close()
	ts.st.Close()

	// Reopen the same folder.
	st2, err := OpenStore(ts.dir)
	if err != nil {
		t.Fatal(err)
	}
	srv2 := httptest.NewServer(routes(st2))
	defer srv2.Close()
	defer st2.Close()

	resp, _ := srv2.Client().Get(srv2.URL + "/lease?camera=c")
	var lv map[string]any
	json.NewDecoder(resp.Body).Decode(&lv)
	resp.Body.Close()
	if resp.StatusCode != 200 || lv["holder"] != "h" || lv["token"] != tok {
		t.Fatalf("lease after restart: %d %v", resp.StatusCode, lv)
	}
	// Renew works through the restarted server.
	r, _ := http.Post(srv2.URL+"/renew", "application/json", strings.NewReader(
		`{"camera":"c","holder":"h","token":`+jsonNum(tok.(float64))+`,"ttl_ms":600000}`))
	r.Body.Close()
	if r.StatusCode != 200 {
		t.Fatalf("renew after restart: %d", r.StatusCode)
	}
}

// Sanity: the routes handler answers a plain request over a raw conn.
func TestRawRequestLine(t *testing.T) {
	ts := newServer(t)
	conn, err := net.Dial("tcp", strings.TrimPrefix(ts.srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET /lease?camera=c HTTP/1.1\r\nHost: x\r\n\r\n")
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(line, "HTTP/1.1 404") {
		t.Fatalf("status line: %q", line)
	}
}
