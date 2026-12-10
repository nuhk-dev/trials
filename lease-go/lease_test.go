package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const logName = "leases.jsonl"

func openAt(t *testing.T, dir string) (*httptest.Server, *store, func()) {
	t.Helper()
	st, err := openStore(filepath.Join(dir, logName))
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	ts := httptest.NewServer(&server{st: st})
	var once sync.Once
	closeFn := func() {
		once.Do(func() {
			ts.Close()
			if err := st.close(); err != nil {
				t.Errorf("store close: %v", err)
			}
		})
	}
	t.Cleanup(closeFn)
	return ts, st, closeFn
}

func newTest(t *testing.T) (*httptest.Server, *store) {
	t.Helper()
	ts, st, _ := openAt(t, t.TempDir())
	return ts, st
}

func do(t *testing.T, ts *httptest.Server, method, path, body string) (int, map[string]any) {
	t.Helper()
	var rd *strings.Reader = strings.NewReader("")
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, ts.URL+path, rd)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode response body of %s %s: %v", method, path, err)
	}
	return resp.StatusCode, out
}

func postJSON(t *testing.T, ts *httptest.Server, path, body string) (int, map[string]any) {
	t.Helper()
	return do(t, ts, http.MethodPost, path, body)
}

func num(m map[string]any, key string) float64 {
	v, _ := m[key].(float64)
	return v
}

func str(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestAcquireConflictRenewReleaseLease(t *testing.T) {
	ts, _ := newTest(t)

	code, out := postJSON(t, ts, "/acquire", `{"camera":"cam1","holder":"alice","ttl_ms":60000}`)
	if code != 200 || num(out, "token") != 1 {
		t.Fatalf("first acquire: %d %v", code, out)
	}

	// Same holder while held: still 409.
	code, out = postJSON(t, ts, "/acquire", `{"camera":"cam1","holder":"alice","ttl_ms":60000}`)
	if code != 409 || str(out, "holder") != "alice" {
		t.Fatalf("second acquire same holder: %d %v", code, out)
	}
	code, out = postJSON(t, ts, "/acquire", `{"camera":"cam1","holder":"bob","ttl_ms":60000}`)
	if code != 409 || str(out, "holder") != "alice" {
		t.Fatalf("second acquire other holder: %d %v", code, out)
	}

	// Renew: wrong token / wrong holder / right one.
	if code, _ = postJSON(t, ts, "/renew", `{"camera":"cam1","holder":"alice","token":7,"ttl_ms":60000}`); code != 409 {
		t.Fatalf("renew wrong token: %d", code)
	}
	if code, _ = postJSON(t, ts, "/renew", `{"camera":"cam1","holder":"bob","token":1,"ttl_ms":60000}`); code != 409 {
		t.Fatalf("renew wrong holder: %d", code)
	}
	if code, _ = postJSON(t, ts, "/renew", `{"camera":"cam1","holder":"alice","token":1,"ttl_ms":60000}`); code != 200 {
		t.Fatalf("renew ok: %d", code)
	}

	code, out = do(t, ts, http.MethodGet, "/lease?camera=cam1", "")
	if code != 200 || str(out, "holder") != "alice" || num(out, "token") != 1 {
		t.Fatalf("lease: %d %v", code, out)
	}

	// Release with wrong token keeps the lease; right token frees it.
	if code, _ = postJSON(t, ts, "/release", `{"camera":"cam1","holder":"alice","token":99}`); code != 409 {
		t.Fatalf("release wrong token: %d", code)
	}
	if code, _ = postJSON(t, ts, "/release", `{"camera":"cam1","holder":"alice","token":1}`); code != 200 {
		t.Fatalf("release ok: %d", code)
	}
	if code, _ = do(t, ts, http.MethodGet, "/lease?camera=cam1", ""); code != 404 {
		t.Fatalf("lease after release: %d", code)
	}

	// Tokens only ever rise, even after a release.
	code, out = postJSON(t, ts, "/acquire", `{"camera":"cam1","holder":"bob","ttl_ms":60000}`)
	if code != 200 || num(out, "token") != 2 {
		t.Fatalf("re-acquire token: %d %v", code, out)
	}

	// /write accepts only the newest token ever issued.
	if code, _ = postJSON(t, ts, "/write", `{"camera":"cam1","token":1,"seq":5}`); code != 409 {
		t.Fatalf("write old token: %d", code)
	}
	if code, _ = postJSON(t, ts, "/write", `{"camera":"cam1","token":2,"seq":5}`); code != 200 {
		t.Fatalf("write newest token: %d", code)
	}
	// seq may be ignored entirely.
	if code, _ = postJSON(t, ts, "/write", `{"camera":"cam1","token":2}`); code != 200 {
		t.Fatalf("write without seq: %d", code)
	}
	if code, _ = postJSON(t, ts, "/write", `{"camera":"cam1","token":2,"seq":"whatever"}`); code != 200 {
		t.Fatalf("write odd seq: %d", code)
	}
	// Unknown camera never had a token.
	if code, _ = postJSON(t, ts, "/write", `{"camera":"nope","token":1,"seq":1}`); code != 409 {
		t.Fatalf("write unknown camera: %d", code)
	}
}

func TestValidation(t *testing.T) {
	ts, _ := newTest(t)

	bad := []struct{ path, body string }{
		{"/acquire", ``},
		{"/acquire", `not json`},
		{"/acquire", `[]`},
		{"/acquire", `"x"`},
		{"/acquire", `{"camera":"c","holder":"h"}`},          // ttl_ms missing
		{"/acquire", `{"camera":"c","ttl_ms":5}`},            // holder missing
		{"/acquire", `{"holder":"h","ttl_ms":5}`},            // camera missing
		{"/acquire", `{"camera":"","holder":"h","ttl_ms":5}`},
		{"/acquire", `{"camera":5,"holder":"h","ttl_ms":5}`}, // not a string
		{"/acquire", `{"camera":"c","holder":"","ttl_ms":5}`},
		{"/acquire", `{"camera":"c","holder":"h","ttl_ms":0}`},
		{"/acquire", `{"camera":"c","holder":"h","ttl_ms":-1}`},
		{"/acquire", `{"camera":"c","holder":"h","ttl_ms":86400001}`},
		{"/acquire", `{"camera":"c","holder":"h","ttl_ms":1.5}`},   // not whole
		{"/acquire", `{"camera":"c","holder":"h","ttl_ms":1e3}`},   // not whole
		{"/acquire", `{"camera":"c","holder":"h","ttl_ms":"50"}`},  // not a number
		{"/acquire", `{"camera":"` + strings.Repeat("c", 201) + `","holder":"h","ttl_ms":5}`},
		{"/acquire", `{"camera":"c","holder":"` + strings.Repeat("h", 201) + `","ttl_ms":5}`},
		{"/renew", `{"camera":"c","holder":"h","ttl_ms":5}`},         // token missing
		{"/renew", `{"camera":"c","holder":"h","token":0,"ttl_ms":5}`},
		{"/renew", `{"camera":"c","holder":"h","token":-3,"ttl_ms":5}`},
		{"/renew", `{"camera":"c","holder":"h","token":"1","ttl_ms":5}`},
		{"/renew", `{"camera":"c","holder":"h","token":1.5,"ttl_ms":5}`},
		{"/release", `{"camera":"c","holder":"h"}`},                   // token missing
		{"/release", `{"camera":"c","token":1}`},                      // holder missing
		{"/write", `{"camera":"c"}`},                                  // token missing
		{"/write", `{"camera":"c","token":0,"seq":1}`},                // token < 1
		{"/write", `{"camera":"","token":1,"seq":1}`},
	}
	for i, b := range bad {
		if code, _ := postJSON(t, ts, b.path, b.body); code != 400 {
			t.Errorf("case %d %s %s: want 400, got %d", i, b.path, b.body, code)
		}
	}

	// Boundary values are valid.
	if code, _ := postJSON(t, ts, "/acquire", `{"camera":"`+strings.Repeat("c", 200)+`","holder":"`+strings.Repeat("h", 200)+`","ttl_ms":86400000}`); code != 200 {
		t.Errorf("max-size names and ttl: want 200, got %d", code)
	}
	if code, _ := postJSON(t, ts, "/acquire", `{"camera":"b","holder":"h","ttl_ms":1}`); code != 200 {
		t.Errorf("min ttl: want 200, got %d", code)
	}
}

func TestMethodsAndPaths(t *testing.T) {
	ts, _ := newTest(t)

	for _, tc := range []struct{ method, path string; want int }{
		{http.MethodGet, "/acquire", 405},
		{http.MethodGet, "/renew", 405},
		{http.MethodPost, "/lease", 405},
		{http.MethodDelete, "/release", 405},
		{http.MethodGet, "/write", 405},
		{http.MethodPut, "/lease", 405},
		{http.MethodPost, "/nope", 404},
		{http.MethodGet, "/nope", 404},
		{http.MethodGet, "/acquire/", 404},
		{http.MethodGet, "/", 404},
	} {
		if code, _ := do(t, ts, tc.method, tc.path, ""); code != tc.want {
			t.Errorf("%s %s: want %d, got %d", tc.method, tc.path, tc.want, code)
		}
	}

	// GET /lease needs exactly one valid camera param.
	for _, p := range []string{"/lease", "/lease?camera=", "/lease?camera=a&camera=b", "/lease?camera=" + strings.Repeat("c", 201)} {
		if code, _ := do(t, ts, http.MethodGet, p, ""); code != 400 {
			t.Errorf("GET %s: want 400, got %d", p, code)
		}
	}
}

func TestBodySizeLimit(t *testing.T) {
	ts, _ := newTest(t)
	base := `{"camera":"big","holder":"h","ttl_ms":60000}`

	// Exactly 64 KiB is allowed (padding is valid JSON whitespace).
	if body := base + strings.Repeat(" ", 65536-len(base)); len(body) == 65536 {
		if code, _ := postJSON(t, ts, "/acquire", body); code == 413 || code >= 500 {
			t.Fatalf("64 KiB body: want success, got %d", code)
		}
	} else {
		t.Fatalf("padding math wrong")
	}
	// One byte over must be 413.
	over := base + strings.Repeat(" ", 65537-len(base))
	if code, _ := postJSON(t, ts, "/acquire", over); code != 413 {
		t.Fatalf("oversize body: want 413, got %d", code)
	}
}

func TestExpiryByClock(t *testing.T) {
	ts, st := newTest(t)
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	st.now = clk.Now

	if code, _ := postJSON(t, ts, "/acquire", `{"camera":"c","holder":"h","ttl_ms":1000}`); code != 200 {
		t.Fatalf("acquire: %d", code)
	}
	clk.Advance(999 * time.Millisecond)
	if code, _ := do(t, ts, http.MethodGet, "/lease?camera=c", ""); code != 200 {
		t.Fatalf("lease just before expiry: %d", code)
	}
	clk.Advance(time.Millisecond) // now == expire time -> lease over
	if code, _ := do(t, ts, http.MethodGet, "/lease?camera=c", ""); code != 404 {
		t.Fatalf("lease at expiry instant: %d", code)
	}
	if code, _ := postJSON(t, ts, "/renew", `{"camera":"c","holder":"h","token":1,"ttl_ms":1000}`); code != 409 {
		t.Fatalf("renew expired: %d", code)
	}
	// A new lease after expiry is granted with a newer token.
	if code, _ := postJSON(t, ts, "/acquire", `{"camera":"c","holder":"h2","ttl_ms":1000}`); code != 200 {
		t.Fatalf("acquire after expiry: %d", code)
	}
	if code, _ := postJSON(t, ts, "/write", `{"camera":"c","token":1,"seq":1}`); code != 409 {
		t.Fatalf("write stale token: %d", code)
	}
	if code, _ := postJSON(t, ts, "/write", `{"camera":"c","token":2,"seq":1}`); code != 200 {
		t.Fatalf("write newest token: %d", code)
	}
}

// /write keeps accepting the newest token even after the lease expired.
func TestWriteAfterExpiry(t *testing.T) {
	ts, st := newTest(t)
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	st.now = clk.Now

	if code, _ := postJSON(t, ts, "/acquire", `{"camera":"c","holder":"h","ttl_ms":100}`); code != 200 {
		t.Fatalf("acquire: %d", code)
	}
	clk.Advance(200 * time.Millisecond)
	if code, _ := postJSON(t, ts, "/write", `{"camera":"c","token":1,"seq":1}`); code != 200 {
		t.Fatalf("write after expiry of newest lease: %d", code)
	}
}

func TestRenewExtendsExpiry(t *testing.T) {
	ts, st := newTest(t)
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	st.now = clk.Now

	if code, _ := postJSON(t, ts, "/acquire", `{"camera":"c","holder":"h","ttl_ms":1000}`); code != 200 {
		t.Fatalf("acquire: %d", code)
	}
	clk.Advance(800 * time.Millisecond)
	if code, _ := postJSON(t, ts, "/renew", `{"camera":"c","holder":"h","token":1,"ttl_ms":1000}`); code != 200 {
		t.Fatalf("renew: %d", code)
	}
	clk.Advance(900 * time.Millisecond) // 900ms after the renew, still inside
	if code, _ := do(t, ts, http.MethodGet, "/lease?camera=c", ""); code != 200 {
		t.Fatalf("lease after renew: %d", code)
	}
	clk.Advance(200 * time.Millisecond) // now past the new expiry
	if code, _ := do(t, ts, http.MethodGet, "/lease?camera=c", ""); code != 404 {
		t.Fatalf("lease after renewed expiry: %d", code)
	}
}

func TestRestartKeepsState(t *testing.T) {
	dir := t.TempDir()
	ts, _, close1 := openAt(t, dir)

	if code, _ := postJSON(t, ts, "/acquire", `{"camera":"c1","holder":"a","ttl_ms":600000}`); code != 200 {
		t.Fatalf("acquire c1: %d", code)
	}
	if code, _ := postJSON(t, ts, "/renew", `{"camera":"c1","holder":"a","token":1,"ttl_ms":600000}`); code != 200 {
		t.Fatalf("renew c1: %d", code)
	}
	if code, _ := postJSON(t, ts, "/acquire", `{"camera":"c2","holder":"b","ttl_ms":600000}`); code != 200 {
		t.Fatalf("acquire c2: %d", code)
	}
	close1()

	// Reopen the same folder, as if the process had been killed and restarted.
	ts2, _, _ := openAt(t, dir)
	code, out := do(t, ts2, http.MethodGet, "/lease?camera=c1", "")
	if code != 200 || str(out, "holder") != "a" || num(out, "token") != 1 {
		t.Fatalf("c1 after restart: %d %v", code, out)
	}
	if code, _ := postJSON(t, ts2, "/acquire", `{"camera":"c2","holder":"x","ttl_ms":600000}`); code != 409 {
		t.Fatalf("c2 after restart should be held: %d", code)
	}
	// Tokens still only rise after a restart.
	if code, _ := postJSON(t, ts2, "/release", `{"camera":"c1","holder":"a","token":1}`); code != 200 {
		t.Fatalf("release c1: %d", code)
	}
	code, out = postJSON(t, ts2, "/acquire", `{"camera":"c1","holder":"z","ttl_ms":600000}`)
	if code != 200 || num(out, "token") != 2 {
		t.Fatalf("re-acquire after restart: %d %v", code, out)
	}
	// Old token is no longer the newest ever issued.
	if code, _ := postJSON(t, ts2, "/write", `{"camera":"c1","token":1,"seq":1}`); code != 409 {
		t.Fatalf("write old token after restart: %d", code)
	}
}

func TestExpirySurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	ts, _, close1 := openAt(t, dir)
	if code, _ := postJSON(t, ts, "/acquire", `{"camera":"c","holder":"h","ttl_ms":1}`); code != 200 {
		t.Fatalf("acquire: %d", code)
	}
	time.Sleep(5 * time.Millisecond) // lease dies by wall clock
	close1()

	ts2, _, _ := openAt(t, dir)
	if code, _ := do(t, ts2, http.MethodGet, "/lease?camera=c", ""); code != 404 {
		t.Fatalf("expired lease after restart: %d", code)
	}
	// And a long lease is neither extended nor shortened by the restart.
	if code, _ := postJSON(t, ts2, "/acquire", `{"camera":"d","holder":"h","ttl_ms":60000}`); code != 200 {
		t.Fatalf("acquire d: %d", code)
	}
	ts3, _, _ := openAt(t, dir)
	if code, _ := do(t, ts3, http.MethodGet, "/lease?camera=d", ""); code != 200 {
		t.Fatalf("held lease after restart: %d", code)
	}
}

func TestTornTailReplay(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, logName)
	exp := time.Now().Add(time.Hour).UnixMilli()
	good, err := json.Marshal(leaseRec{Op: "a", Camera: "X", Holder: "h1", Token: 1, Expire: exp})
	if err != nil {
		t.Fatal(err)
	}
	content := append(good, '\n')
	content = append(content, `{"op":"a","camera":"Y","tok`...) // torn tail
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}

	ts, _, _ := openAt(t, dir)
	code, out := do(t, ts, http.MethodGet, "/lease?camera=X", "")
	if code != 200 || str(out, "holder") != "h1" || num(out, "token") != 1 {
		t.Fatalf("good record after torn replay: %d %v", code, out)
	}
	// The torn tail was truncated away; the log ends with the good record.
	if got := string(mustRead(t, path)); got != string(good)+"\n" {
		t.Fatalf("torn tail not truncated: %q", got)
	}
	if code, _ := postJSON(t, ts, "/acquire", `{"camera":"Y","holder":"h","ttl_ms":60000}`); code != 200 {
		t.Fatalf("acquire Y: %d", code)
	}
	// Appends keep working after the truncate, one record per line.
	if code, _ := postJSON(t, ts, "/release", `{"camera":"X","holder":"h1","token":1}`); code != 200 {
		t.Fatalf("release X: %d", code)
	}
	lines := strings.Split(strings.TrimRight(string(mustRead(t, path)), "\n"), "\n")
	if len(lines) != 3 { // good record, Y acquire, X release
		t.Fatalf("log has %d lines: %q", len(lines), lines)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func dialTo(ts *httptest.Server) (net.Conn, error) {
	return net.Dial("tcp", ts.Listener.Addr().String())
}

func TestConcurrentAcquireExactlyOneWinner(t *testing.T) {
	ts, _ := newTest(t)
	const n = 32
	var ok, conflict int32
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, _ := postJSON(t, ts, "/acquire", `{"camera":"hot","holder":"any","ttl_ms":60000}`)
			switch code {
			case 200:
				atomic.AddInt32(&ok, 1)
			case 409:
				atomic.AddInt32(&conflict, 1)
			default:
				t.Errorf("unexpected acquire code %d", code)
			}
		}()
	}
	wg.Wait()
	if ok != 1 || conflict != n-1 {
		t.Fatalf("want exactly 1 winner, got ok=%d conflict=%d", ok, conflict)
	}
}

// Many simultaneous acquires with distinct holders: exactly one wins, and
// every 409 names the winner in the spec shape {holder}.
func TestOneWinnerUnderContention(t *testing.T) {
	ts, _ := newTest(t)
	const n = 64
	var ok, conflict int32
	var wg sync.WaitGroup
	codes := make([]int, n)
	holders := make([]string, n)
	tokens := make([]float64, n)
	winner := ""
	var wmu sync.Mutex
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			h := fmt.Sprintf("h%02d", i)
			code, out := postJSON(t, ts, "/acquire", fmt.Sprintf(`{"camera":"hot","holder":%q,"ttl_ms":60000}`, h))
			codes[i] = code
			switch code {
			case 200:
				tokens[i] = num(out, "token")
				wmu.Lock()
				if winner != "" {
					t.Errorf("second winner %s alongside %s", h, winner)
				}
				winner = h
				wmu.Unlock()
				atomic.AddInt32(&ok, 1)
			case 409:
				holders[i] = str(out, "holder")
				atomic.AddInt32(&conflict, 1)
			default:
				t.Errorf("unexpected acquire code %d", code)
			}
		}(i)
	}
	wg.Wait()
	if ok != 1 || conflict != n-1 || winner == "" {
		t.Fatalf("want exactly 1 winner, got ok=%d conflict=%d", ok, conflict)
	}
	if tokens200 := tokens[firstIndex(codes, 200)]; tokens200 != 1 {
		t.Fatalf("winner token: want 1, got %v", tokens200)
	}
	for i, c := range codes {
		if c == 409 && holders[i] != winner {
			t.Errorf("409 from %d names %q, want winner %q", i, holders[i], winner)
		}
	}
	code, out := do(t, ts, http.MethodGet, "/lease?camera=hot", "")
	if code != 200 || str(out, "holder") != winner || num(out, "token") != 1 {
		t.Fatalf("lease after contention: %d %v, want %s", code, out, winner)
	}
}

func firstIndex(a []int, v int) int {
	for i, x := range a {
		if x == v {
			return i
		}
	}
	return -1
}

// Same burst but with a pretend slow disk (30 ms per fsync). Serial
// per-request fsyncs would need >= 3 s of just fsyncing; grouped commits
// coalesce the burst into a handful, so everything must finish quickly and
// still leave exactly one winner.
func TestOneWinnerUnderSlowDisk(t *testing.T) {
	ts, st := newTest(t)
	st.syncDelay = 30 * time.Millisecond
	const n = 100
	var ok, conflict int32
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			code, _ := postJSON(t, ts, "/acquire", fmt.Sprintf(`{"camera":"slow","holder":"h%03d","ttl_ms":60000}`, i))
			switch code {
			case 200:
				atomic.AddInt32(&ok, 1)
			case 409:
				atomic.AddInt32(&conflict, 1)
			default:
				t.Errorf("unexpected acquire code %d", code)
			}
		}(i)
	}
	wg.Wait()
	if ok != 1 || conflict != n-1 {
		t.Fatalf("want exactly 1 winner, got ok=%d conflict=%d", ok, conflict)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("contention burst took %v with 30ms fsync: appends are not being grouped", d)
	}
}

func TestSlowClientDoesNotBlockOthers(t *testing.T) {
	ts, _ := newTest(t)

	conn, err := dialTo(ts)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	// Start a request but never finish it: a silent, half-open client.
	fmt.Fprint(conn, "POST /acquire HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\npartial")

	// Other clients must keep being served with fresh tokens.
	if code, _ := postJSON(t, ts, "/acquire", `{"camera":"other","holder":"h","ttl_ms":60000}`); code != 200 {
		t.Fatalf("other client while one is silent: %d", code)
	}
	if code, _ := do(t, ts, http.MethodGet, "/lease?camera=other", ""); code != 200 {
		t.Fatalf("other client lease: %d", code)
	}
}
