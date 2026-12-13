package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------- helpers ----------

type testApp struct {
	app *server
	dir string
}

func newTestApp(t *testing.T, dir string) *testApp {
	t.Helper()
	st, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return &testApp{app: &server{st: st}, dir: dir}
}

func (a *testApp) do(method, path string, body any) *httptest.ResponseRecorder {
	var r *http.Request
	if body == nil {
		r = httptest.NewRequest(method, path, nil)
	} else {
		b, _ := json.Marshal(body)
		r = httptest.NewRequest(method, path, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	a.app.ServeHTTP(w, r)
	return w
}

func (a *testApp) put(t *testing.T, id, data, key string) int {
	t.Helper()
	w := a.do("POST", "/put", map[string]string{"id": id, "data": data, "key": key})
	if w.Code != 200 {
		t.Fatalf("put %s: status %d body %s", id, w.Code, w.Body.String())
	}
	var out struct{ N int }
	json.Unmarshal(w.Body.Bytes(), &out)
	return out.N
}

func (a *testApp) since(t *testing.T, query string) (int, []changeOut, uint64) {
	t.Helper()
	w := a.do("GET", "/since?"+query, nil)
	if w.Code != 200 {
		t.Fatalf("since %s: status %d body %s", query, w.Code, w.Body.String())
	}
	var resp struct {
		Changes []changeOut `json:"changes"`
		Last    uint64      `json:"last"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("since %s: bad json %s", query, w.Body.String())
	}
	return w.Code, resp.Changes, resp.Last
}

// ---------- basic API ----------

func TestPutAndSince(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	n1 := a.put(t, "a", "hello", "k1")
	n2 := a.put(t, "b", "", "k2")
	if n1 != 1 || n2 != 2 {
		t.Fatalf("numbering: %d %d, want 1 2", n1, n2)
	}
	_, ch, last := a.since(t, "n=0")
	if last != 2 || len(ch) != 2 {
		t.Fatalf("want 2 changes last=2, got %d last=%d", len(ch), last)
	}
	if ch[0].N != 1 || ch[0].ID != "a" || ch[0].Op != "put" || ch[0].Data == nil || *ch[0].Data != "hello" {
		t.Fatalf("bad first change: %+v", ch[0])
	}
	if ch[1].Data == nil || *ch[1].Data != "" {
		t.Fatalf("empty put data must be present: %+v", ch[1])
	}
	_, ch, _ = a.since(t, "n=1")
	if len(ch) != 1 || ch[0].N != 2 {
		t.Fatalf("n=1: want 1 change n=2, got %+v", ch)
	}
}

func TestRemoveFlow(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	a.put(t, "x", "d", "pk")
	w := a.do("POST", "/remove", map[string]string{"id": "nope", "key": "rk"})
	if w.Code != 404 {
		t.Fatalf("remove missing id: want 404, got %d", w.Code)
	}
	// a 404 must not use up the key: the same key works for a later op
	a.put(t, "y", "e", "rk")
	w = a.do("POST", "/remove", map[string]string{"id": "nope", "key": "rk"})
	if w.Code != 409 {
		t.Fatalf("reuse of used key: want 409, got %d", w.Code)
	}
	// fresh key, existing id
	w = a.do("POST", "/remove", map[string]string{"id": "x", "key": "rk2"})
	if w.Code != 200 {
		t.Fatalf("remove: want 200, got %d %s", w.Code, w.Body.String())
	}
	var out struct{ N int }
	json.Unmarshal(w.Body.Bytes(), &out)
	_, ch, _ := a.since(t, "n=0&limit=1000")
	var rem *changeOut
	for i := range ch {
		if ch[i].Op == "remove" {
			rem = &ch[i]
		}
	}
	if rem == nil || rem.ID != "x" || rem.Data != nil {
		t.Fatalf("remove change must have op=remove and no data: %+v", rem)
	}
	// id no longer exists
	w = a.do("POST", "/remove", map[string]string{"id": "x", "key": "rk3"})
	if w.Code != 404 {
		t.Fatalf("remove gone id: want 404, got %d", w.Code)
	}
}

func TestRemoveThenPutAgain(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	a.put(t, "x", "d", "p1")
	w := a.do("POST", "/remove", map[string]string{"id": "x", "key": "r1"})
	if w.Code != 200 {
		t.Fatalf("remove: %d", w.Code)
	}
	// the id can be put again, it gets a new number
	n := a.put(t, "x", "d2", "p2")
	if n <= 2 {
		t.Fatalf("re-put number %d, want > 2", n)
	}
	w = a.do("POST", "/remove", map[string]string{"id": "x", "key": "r2"})
	if w.Code != 200 {
		t.Fatalf("remove re-put id: %d", w.Code)
	}
}

// ---------- key idempotency ----------

func TestKeyIdempotency(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	n1 := a.put(t, "a", "hello", "k1")
	n2 := a.put(t, "a", "hello", "k1")
	if n1 != n2 {
		t.Fatalf("duplicate key: %d vs %d", n1, n2)
	}
	_, ch, last := a.since(t, "n=0")
	if last != 1 || len(ch) != 1 {
		t.Fatalf("duplicate added something: last=%d len=%d", last, len(ch))
	}
	w := a.do("POST", "/put", map[string]string{"id": "a", "data": "other", "key": "k1"})
	if w.Code != 409 {
		t.Fatalf("same key different body: want 409, got %d", w.Code)
	}
	// same key used for a remove of the same id is still "different"
	w = a.do("POST", "/remove", map[string]string{"id": "a", "key": "k1"})
	if w.Code != 409 {
		t.Fatalf("put-key reused by remove: want 409, got %d", w.Code)
	}
}

func TestKeyPersistenceAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	a := newTestApp(t, dir)
	n := a.put(t, "a", "hello", "k1")
	a.app.st.Close()
	b := newTestApp(t, dir)
	w := b.do("POST", "/put", map[string]string{"id": "a", "data": "hello", "key": "k1"})
	if w.Code != 200 {
		t.Fatalf("after restart: %d %s", w.Code, w.Body.String())
	}
	var out struct{ N int }
	json.Unmarshal(w.Body.Bytes(), &out)
	if out.N != n {
		t.Fatalf("after restart n=%d, want %d", out.N, n)
	}
	w = b.do("POST", "/put", map[string]string{"id": "a", "data": "changed", "key": "k1"})
	if w.Code != 409 {
		t.Fatalf("after restart conflict: %d", w.Code)
	}
	_, _, last := b.since(t, "n=0")
	if last != uint64(n) {
		t.Fatalf("after restart last=%d, want %d", last, n)
	}
}

func TestDataPersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	a := newTestApp(t, dir)
	a.put(t, "a", "d1", "k1")
	a.put(t, "b", "d2", "k2")
	a.app.st.Close()
	b := newTestApp(t, dir)
	_, ch, last := b.since(t, "n=0")
	if last != 2 || len(ch) != 2 || ch[0].Data == nil || *ch[0].Data != "d1" {
		t.Fatalf("after restart: last=%d ch=%+v", last, ch)
	}
}

// ---------- status codes ----------

func TestStatusCodes(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	// 400: malformed json
	r := httptest.NewRequest("POST", "/put", strings.NewReader("{"))
	w := httptest.NewRecorder()
	a.app.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("malformed json: %d", w.Code)
	}
	cases := []struct {
		name    string
		method  string
		path    string
		body    any
		want    int
	}{
		{"put missing key", "POST", "/put", map[string]string{"id": "a", "data": "d"}, 400},
		{"put missing data", "POST", "/put", map[string]string{"id": "a", "key": "k"}, 400},
		{"put empty id", "POST", "/put", map[string]string{"id": "", "data": "d", "key": "k"}, 400},
		{"put empty key", "POST", "/put", map[string]string{"id": "a", "data": "d", "key": ""}, 400},
		{"put id too long", "POST", "/put", map[string]string{"id": strings.Repeat("x", 201), "data": "d", "key": "k"}, 400},
		{"put key too long", "POST", "/put", map[string]string{"id": "a", "data": "d", "key": strings.Repeat("x", 201)}, 400},
		{"put data too long", "POST", "/put", map[string]string{"id": "a", "data": strings.Repeat("x", 32769), "key": "k"}, 413},
		{"remove missing key", "POST", "/remove", map[string]string{"id": "a"}, 400},
		{"remove missing id", "POST", "/remove", map[string]string{"key": "k"}, 400},
		{"remove gone id", "POST", "/remove", map[string]string{"id": "gone", "key": "k"}, 404},
		{"since no n", "GET", "/since?", nil, 400},
		{"since n text", "GET", "/since?n=abc", nil, 400},
		{"since n negative", "GET", "/since?n=-1", nil, 400},
		{"since limit 0", "GET", "/since?n=0&limit=0", nil, 400},
		{"since limit 1001", "GET", "/since?n=0&limit=1001", nil, 400},
		{"since limit text", "GET", "/since?n=0&limit=x", nil, 400},
		{"since wait 30001", "GET", "/since?n=0&wait_ms=30001", nil, 400},
		{"since wait negative", "GET", "/since?n=0&wait_ms=-5", nil, 400},
		{"put wrong method", "GET", "/put", nil, 405},
		{"remove wrong method", "PUT", "/remove", nil, 405},
		{"since wrong method", "POST", "/since", nil, 405},
		{"unknown path", "GET", "/nope", nil, 404},
		{"unknown path post", "POST", "/other", map[string]string{}, 404},
	}
	for _, c := range cases {
		w := a.do(c.method, c.path, c.body)
		if w.Code != c.want {
			t.Errorf("%s: got %d want %d (body %s)", c.name, w.Code, c.want, w.Body.String())
		}
	}
	// 410: n above feed
	a.put(t, "a", "d", "k1")
	w = a.do("GET", "/since?n=5", nil)
	if w.Code != 410 {
		t.Fatalf("n above feed: %d", w.Code)
	}
	// n == last is fine
	w = a.do("GET", "/since?n=1", nil)
	if w.Code != 200 {
		t.Fatalf("n == last: %d", w.Code)
	}
}

func TestEmptyFeedSince(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	_, ch, last := a.since(t, "n=0")
	if last != 0 || len(ch) != 0 {
		t.Fatalf("empty feed: last=%d len=%d", last, len(ch))
	}
}

// ---------- limit ----------

func TestLimit(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	for i := 0; i < 250; i++ {
		a.put(t, fmt.Sprintf("id%d", i), "d", fmt.Sprintf("k%d", i))
	}
	_, ch, last := a.since(t, "n=0")
	if len(ch) != 100 || last != 250 {
		t.Fatalf("default limit: got %d changes last=%d, want 100/250", len(ch), last)
	}
	_, ch, _ = a.since(t, "n=0&limit=1000")
	if len(ch) != 250 {
		t.Fatalf("limit=1000: got %d, want 250", len(ch))
	}
	_, ch, _ = a.since(t, "n=0&limit=10")
	if len(ch) != 10 || ch[0].N != 1 || ch[9].N != 10 {
		t.Fatalf("limit=10: %+v", ch)
	}
}

// ---------- long polling ----------

func TestLongPollWakes(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	a.put(t, "a", "d", "k0")
	go func() {
		time.Sleep(50 * time.Millisecond)
		a.app.st.Put("b", "d2", "k1")
	}()
	start := time.Now()
	_, ch, _ := a.since(t, "n=1&wait_ms=5000")
	if time.Since(start) > 4*time.Second {
		t.Fatalf("did not wake promptly")
	}
	if len(ch) != 1 || ch[0].ID != "b" {
		t.Fatalf("wake: %+v", ch)
	}
}

func TestLongPollTimeout(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	start := time.Now()
	_, ch, last := a.since(t, "n=0&wait_ms=300")
	el := time.Since(start)
	if len(ch) != 0 || last != 0 {
		t.Fatalf("timeout answer: %+v last=%d", ch, last)
	}
	if el < 250*time.Millisecond {
		t.Fatalf("returned too early: %v", el)
	}
}

func TestLongPollManyReaders(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	var wg sync.WaitGroup
	got := int64(0)
	for i := 0; i < 150; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRequest("GET", "/since?n=0&wait_ms=5000", nil)
			w := httptest.NewRecorder()
			a.app.ServeHTTP(w, r)
			var resp struct {
				Changes []changeOut
			}
			json.Unmarshal(w.Body.Bytes(), &resp)
			if len(resp.Changes) > 0 {
				atomic.AddInt64(&got, 1)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	a.app.st.Put("x", "d", "kx")
	wg.Wait()
	if got != 150 {
		t.Fatalf("150 waiters: %d got the change", got)
	}
}

// ---------- numbering ----------

func TestNoGapsConcurrentWriters(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	const writers, perW = 16, 15
	var wg sync.WaitGroup
	for wtr := 0; wtr < writers; wtr++ {
		wg.Add(1)
		go func(wtr int) {
			defer wg.Done()
			for i := 0; i < perW; i++ {
				a.put(t, fmt.Sprintf("id-%d-%d", wtr, i), "d", fmt.Sprintf("key-%d-%d", wtr, i))
			}
		}(wtr)
	}
	wg.Wait()
	total := writers * perW
	seen := make(map[uint64]bool, total)
	n := uint64(0)
	for {
		_, ch, _ := a.since(t, fmt.Sprintf("n=%d&limit=1000", n))
		if len(ch) == 0 {
			break
		}
		for _, c := range ch {
			if seen[c.N] {
				t.Fatalf("duplicate n=%d", c.N)
			}
			seen[c.N] = true
		}
		n = ch[len(ch)-1].N
	}
	if len(seen) != total {
		t.Fatalf("got %d changes, want %d", len(seen), total)
	}
	for i := 1; i <= total; i++ {
		if !seen[uint64(i)] {
			t.Fatalf("gap at %d", i)
		}
	}
}

func TestConcurrentDuplicateKey(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	var wg sync.WaitGroup
	ns := make([]int, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			w := a.do("POST", "/put", map[string]string{"id": "same", "data": "d", "key": "shared"})
			if w.Code != 200 {
				t.Errorf("concurrent dup: %d", w.Code)
				return
			}
			var out struct{ N int }
			json.Unmarshal(w.Body.Bytes(), &out)
			ns[i] = out.N
		}(i)
	}
	wg.Wait()
	for _, n := range ns {
		if n != ns[0] {
			t.Fatalf("concurrent same key: got %v", ns)
		}
	}
	_, ch, last := a.since(t, "n=0")
	if last != 1 || len(ch) != 1 {
		t.Fatalf("concurrent same key added changes: last=%d len=%d", last, len(ch))
	}
}

// ---------- disk full ----------

// TestDiskFull507 simulates a full disk with the store's write hook: every
// commit fails with ENOSPC while the flag is set.
func TestDiskFull507(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	a.put(t, "a", "d1", "k1")
	a.app.st.failWrite.Store(true)
	w := a.do("POST", "/put", map[string]string{"id": "b", "data": "d2", "key": "k2"})
	if w.Code != 507 {
		t.Fatalf("disk full put: %d", w.Code)
	}
	// reads still work
	_, ch, last := a.since(t, "n=0")
	if last != 1 || len(ch) != 1 {
		t.Fatalf("read while full: last=%d len=%d", last, len(ch))
	}
	// a failed write used up no number: after space returns, the next put
	// gets n=2, without a restart
	a.app.st.failWrite.Store(false)
	n := a.put(t, "b", "d2", "k2")
	if n != 2 {
		t.Fatalf("after space: n=%d, want 2 (no gap)", n)
	}
}

// TestDiskFullDegraded exercises the log-scan path: with tables unusable,
// lookups and answers must still be correct, and recovery must resume.
func TestDiskFullDegraded(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	a.put(t, "a", "d1", "k1")
	a.app.st.mu.Lock()
	a.app.st.enterDegraded()
	a.app.st.mu.Unlock()
	// degraded key lookup finds the stored key from the log
	w := a.do("POST", "/put", map[string]string{"id": "a", "data": "d1", "key": "k1"})
	if w.Code != 200 {
		t.Fatalf("degraded idempotent put: %d", w.Code)
	}
	var out struct{ N int }
	json.Unmarshal(w.Body.Bytes(), &out)
	if out.N != 1 {
		t.Fatalf("degraded idempotent n=%d, want 1", out.N)
	}
	// degraded id lookup: a live id is removable
	w = a.do("POST", "/remove", map[string]string{"id": "a", "key": "rk"})
	if w.Code != 200 {
		t.Fatalf("degraded remove: %d", w.Code)
	}
	// and a dead id is not
	w = a.do("POST", "/remove", map[string]string{"id": "a", "key": "rk2"})
	if w.Code != 404 {
		t.Fatalf("degraded remove dead id: %d", w.Code)
	}
	// recovery rebuilds tables and normal mode resumes
	a.app.st.mu.Lock()
	a.app.st.buildTables(0)
	a.app.st.mu.Unlock()
	if a.app.st.degraded {
		t.Fatalf("recovery failed to leave degraded mode")
	}
	n := a.put(t, "z", "d9", "k9")
	if n != 3 {
		t.Fatalf("post-recovery n=%d, want 3", n)
	}
}

// ---------- restart / recovery ----------

func TestRestartRebuildsTablesFromLog(t *testing.T) {
	dir := t.TempDir()
	a := newTestApp(t, dir)
	a.put(t, "a", "d1", "k1")
	a.put(t, "b", "d2", "k2")
	a.do("POST", "/remove", map[string]string{"id": "a", "key": "rk"})
	a.app.st.Close()
	b := newTestApp(t, dir)
	_, ch, last := b.since(t, "n=0")
	if last != 3 || len(ch) != 3 {
		t.Fatalf("after restart: last=%d len=%d", last, len(ch))
	}
	// key table rebuilt: k1 dedups, a is dead
	w := b.do("POST", "/put", map[string]string{"id": "a", "data": "d1", "key": "k1"})
	var out struct{ N int }
	json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 200 || out.N != 1 {
		t.Fatalf("restart key dedup: %d n=%d", w.Code, out.N)
	}
	w = b.do("POST", "/remove", map[string]string{"id": "a", "key": "rk9"})
	if w.Code != 404 {
		t.Fatalf("restart id table: dead id removable: %d", w.Code)
	}
	w = b.do("POST", "/remove", map[string]string{"id": "b", "key": "rk8"})
	if w.Code != 200 {
		t.Fatalf("restart id table: live id not removable: %d", w.Code)
	}
}

func TestTornTailTruncated(t *testing.T) {
	dir := t.TempDir()
	a := newTestApp(t, dir)
	a.put(t, "a", "d1", "k1")
	a.app.st.Close()
	// append garbage to the log: a half-written record must be discarded,
	// the committed record kept
	f, err := os.OpenFile(dir+"/feed.log", os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte{9, 0, 0, 0, 'x', 'y'})
	f.Close()
	b := newTestApp(t, dir)
	_, ch, last := b.since(t, "n=0")
	if last != 1 || len(ch) != 1 {
		t.Fatalf("torn tail: last=%d len=%d", last, len(ch))
	}
	n := b.put(t, "c", "d3", "k3")
	if n != 2 {
		t.Fatalf("after torn tail: n=%d, want 2 (no gap)", n)
	}
}
