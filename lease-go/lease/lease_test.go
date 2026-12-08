package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// srv starts a real server over a fresh Store and returns its base URL.
func srv(t *testing.T) (string, *Store) {
	t.Helper()
	dir := t.TempDir()
	s, err := NewStore(dir)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	ts := httptest.NewServer(http.HandlerFunc((&Handler{store: s}).ServeHTTP))
	t.Cleanup(ts.Close)
	return ts.URL, s
}

// do issues a request and returns the status and raw body.
func do(t *testing.T, url, method, path string, body any) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url+path, r)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return resp.StatusCode, data
}

// doRaw posts a raw body (used to test the 64 KiB cap without JSON encoding).
func doRaw(t *testing.T, url, method, path string, data []byte) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url+path, bytes.NewReader(data))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return resp.StatusCode, body
}

func TestBodyTooLarge(t *testing.T) {
	url, _ := srv(t)
	big := bytes.Repeat([]byte("x"), 65*1024) // > 64 KiB
	if status, _ := doRaw(t, url, "POST", "/acquire", big); status != 413 {
		t.Fatalf("large body: got %d want 413", status)
	}
}

func TestAcquireAndConflict(t *testing.T) {
	url, _ := srv(t)
	status, body := do(t, url, "POST", "/acquire", map[string]any{"camera": "c1", "holder": "h1", "ttl_ms": 1000})
	if status != 200 {
		t.Fatalf("acquire: got %d want 200", status)
	}
	var got struct {
		Token int64 `json:"token"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode: %v (%s)", err, body)
	}
	if got.Token != 1 {
		t.Fatalf("token: got %d want 1", got.Token)
	}
	// Second acquire by anyone, even the same holder, is a conflict.
	status, body = do(t, url, "POST", "/acquire", map[string]any{"camera": "c1", "holder": "h1", "ttl_ms": 1000})
	if status != 409 {
		t.Fatalf("conflict: got %d want 409", status)
	}
	var conf struct {
		Holder string `json:"holder"`
	}
	if err := json.Unmarshal(body, &conf); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if conf.Holder != "h1" {
		t.Fatalf("conflict holder: got %q want h1", conf.Holder)
	}
}

func TestRenewRelease(t *testing.T) {
	url, _ := srv(t)
	do(t, url, "POST", "/acquire", map[string]any{"camera": "c1", "holder": "h1", "ttl_ms": 1000})
	status, _ := do(t, url, "POST", "/renew", map[string]any{"camera": "c1", "holder": "h1", "token": 1, "ttl_ms": 5000})
	if status != 200 {
		t.Fatalf("renew: got %d want 200", status)
	}
	// Wrong token is rejected.
	status, _ = do(t, url, "POST", "/renew", map[string]any{"camera": "c1", "holder": "h1", "token": 99, "ttl_ms": 5000})
	if status != 409 {
		t.Fatalf("renew wrong token: got %d want 409", status)
	}
	status, _ = do(t, url, "POST", "/release", map[string]any{"camera": "c1", "holder": "h1", "token": 1})
	if status != 200 {
		t.Fatalf("release: got %d want 200", status)
	}
	// Releasing again fails.
	status, _ = do(t, url, "POST", "/release", map[string]any{"camera": "c1", "holder": "h1", "token": 1})
	if status != 409 {
		t.Fatalf("release again: got %d want 409", status)
	}
}

func TestReleaseThenAcquire(t *testing.T) {
	url, _ := srv(t)
	do(t, url, "POST", "/acquire", map[string]any{"camera": "c1", "holder": "h1", "ttl_ms": 1000})
	do(t, url, "POST", "/release", map[string]any{"camera": "c1", "holder": "h1", "token": 1})
	status, body := do(t, url, "POST", "/acquire", map[string]any{"camera": "c1", "holder": "h2", "ttl_ms": 1000})
	if status != 200 {
		t.Fatalf("reacquire: got %d want 200", status)
	}
	var got struct {
		Token int64 `json:"token"`
	}
	json.Unmarshal(body, &got)
	if got.Token != 2 {
		t.Fatalf("reacquire token: got %d want 2 (monotonic)", got.Token)
	}
}

func TestLeaseGet(t *testing.T) {
	url, _ := srv(t)
	status, _ := do(t, url, "GET", "/lease?camera=c1", nil)
	if status != 404 {
		t.Fatalf("empty lease: got %d want 404", status)
	}
	do(t, url, "POST", "/acquire", map[string]any{"camera": "c1", "holder": "h1", "ttl_ms": 1000})
	status, body := do(t, url, "GET", "/lease?camera=c1", nil)
	if status != 200 {
		t.Fatalf("lease: got %d want 200", status)
	}
	var got struct {
		Holder string `json:"holder"`
		Token  int64  `json:"token"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Holder != "h1" || got.Token != 1 {
		t.Fatalf("lease body: got %+v", got)
	}
}

func TestWrite(t *testing.T) {
	url, _ := srv(t)
	// No token issued yet.
	status, _ := do(t, url, "POST", "/write", map[string]any{"camera": "c1", "token": 1})
	if status != 409 {
		t.Fatalf("write before acquire: got %d want 409", status)
	}
	do(t, url, "POST", "/acquire", map[string]any{"camera": "c1", "holder": "h1", "ttl_ms": 1000})
	// Newest token (1) wins.
	status, _ = do(t, url, "POST", "/write", map[string]any{"camera": "c1", "token": 1})
	if status != 200 {
		t.Fatalf("write newest: got %d want 200", status)
	}
	// Older token loses.
	status, _ = do(t, url, "POST", "/write", map[string]any{"camera": "c1", "token": 0})
	if status != 409 {
		t.Fatalf("write older: got %d want 409", status)
	}
}

func TestValidation(t *testing.T) {
	url, _ := srv(t)
	cases := []map[string]any{
		{"camera": "", "holder": "h", "ttl_ms": 100},        // empty camera
		{"camera": "c", "holder": "h", "ttl_ms": 0},         // ttl too small
		{"camera": "c", "holder": "h", "ttl_ms": 86400001},  // ttl too large
		{"camera": "c", "holder": "h", "ttl_ms": 12.5},      // not whole
		{"camera": "c", "holder": "h", "ttl_ms": "100"},     // wrong type
		{"camera": "c", "ttl_ms": 100},                     // missing holder
		{"camera": "c", "holder": "h"},                     // missing ttl
	}
	for _, c := range cases {
		status, _ := do(t, url, "POST", "/acquire", c)
		if status != 400 {
			t.Fatalf("case %v: got %d want 400", c, status)
		}
	}
	// Unknown path and wrong method.
	if s, _ := do(t, url, "POST", "/nope", nil); s != 404 {
		t.Fatalf("unknown path: got %d want 404", s)
	}
	if s, _ := do(t, url, "GET", "/acquire", nil); s != 405 {
		t.Fatalf("wrong method: got %d want 405", s)
	}
}

func TestDurability(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	s.now = time.Now

	// Grant a lease; token must be 1.
	tok, _, ok, err := s.acquire("c1", "h1", 1000)
	if err != nil || !ok || tok != 1 {
		t.Fatalf("acquire: tok=%d ok=%v err=%v", tok, ok, err)
	}

	// Simulate a restart on the same folder.
	s2, err := NewStore(dir)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	holder, tok2, ok := s2.lease("c1")
	if !ok || holder != "h1" || tok2 != 1 {
		t.Fatalf("after restart: holder=%q token=%d ok=%v", holder, tok2, ok)
	}

	// Release, then re-acquire must keep tokens monotonic (token 2, not 1).
	if !s2.release("c1", "h1", 1) {
		t.Fatalf("release after restart failed")
	}
	if _, _, _, err := s2.acquire("c1", "h2", 1000); err != nil {
		t.Fatalf("reacquire: %v", err)
	}
	if _, tok3, _ := s2.lease("c1"); tok3 != 2 {
		t.Fatalf("token after restart: got %d want 2", tok3)
	}
}

func TestConcurrency(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	const n = 64
	var wg sync.WaitGroup
	var win, lose int64
	var mu sync.Mutex
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, ok, err := s.acquire("shared", "h", 1000)
			if err != nil {
				t.Errorf("acquire: %v", err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if ok {
				win++
			} else {
				lose++
			}
		}()
	}
	wg.Wait()
	if win != 1 {
		t.Fatalf("winners: got %d want exactly 1", win)
	}
	if int(lose) != n-1 {
		t.Fatalf("losers: got %d want %d", lose, n-1)
	}
}

func TestSlowDiskThroughput(t *testing.T) {
	// Many acquires over distinct cameras must all succeed and stay fast even
	// though each append is fsync'd.
	url, _ := srv(t)
	start := time.Now()
	const n = 200
	for i := 0; i < n; i++ {
		status, _ := do(t, url, "POST", "/acquire", map[string]any{
			"camera": fmt.Sprintf("c%d", i), "holder": "h", "ttl_ms": 1000,
		})
		if status != 200 {
			t.Fatalf("acquire %d: got %d want 200", i, status)
		}
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("%d acquires took %s, want under 10s", n, elapsed)
	}
}
