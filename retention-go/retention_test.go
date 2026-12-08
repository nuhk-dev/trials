package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newServer builds a running HTTP server over temp dirs. freeBytes is what the
// video disk reports as free; tests override it to exercise the space policy.
func newServer(t *testing.T, clockVal string, freeBytes int64) (*server, *httptest.Server, string, string) {
	t.Helper()
	video := t.TempDir()
	state := t.TempDir()
	clock := filepath.Join(t.TempDir(), "clock")
	if err := os.WriteFile(clock, []byte(clockVal), 0o644); err != nil {
		t.Fatal(err)
	}
	st := newStore(state)
	st.load()
	srv := &server{store: st, videoDir: video, clockFile: clock, freeFn: func() int64 { return freeBytes }}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return srv, ts, video, state
}

func mkSeg(t *testing.T, video, camera string, start, length, size int64) {
	t.Helper()
	name := fmt.Sprintf("%013d-%d.mp4", start, length)
	if err := os.MkdirAll(filepath.Join(video, camera), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(video, camera, name), make([]byte, size), 0o644); err != nil {
		t.Fatal(err)
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func putPolicy(t *testing.T, ts *httptest.Server, reserve int64, star map[string]any) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"reserve": reserve, "cameras": map[string]any{"*": star}})
	if code := do(t, ts, "PUT", "/policy", string(body)); code != 200 {
		t.Fatalf("put policy: got %d", code)
	}
}

func do(t *testing.T, ts *httptest.Server, method, path, body string) int {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, ts.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func TestRouting(t *testing.T) {
	_, ts, _, _ := newServer(t, "1000", 1<<40)
	if c := do(t, ts, "PUT", "/policy", `{"x":1}`); c != 400 {
		t.Fatalf("malformed: got %d want 400", c)
	}
	if c := do(t, ts, "GET", "/nope", ""); c != 404 {
		t.Fatalf("unknown: got %d want 404", c)
	}
	if c := do(t, ts, "GET", "/policy", ""); c != 405 {
		t.Fatalf("wrong method: got %d want 405", c)
	}
	if c := do(t, ts, "GET", "/hold/abc", ""); c != 405 {
		t.Fatalf("hold wrong method: got %d want 405", c)
	}
}

func TestHoldsLifecycle(t *testing.T) {
	_, ts, _, _ := newServer(t, "1000", 1<<40)
	putPolicy(t, ts, 0, map[string]any{"min": 0, "max": 100})

	if c := do(t, ts, "PUT", "/hold", `{"id":"a","camera":"c","from":10,"to":20}`); c != 200 {
		t.Fatalf("put hold: got %d", c)
	}
	if c := do(t, ts, "PUT", "/hold", `{"id":"a","camera":"c","from":10,"to":20}`); c != 200 {
		t.Fatalf("idempotent: got %d want 200", c)
	}
	if c := do(t, ts, "PUT", "/hold", `{"id":"a","camera":"c","from":10,"to":99}`); c != 409 {
		t.Fatalf("conflict: got %d want 409", c)
	}
	if c := do(t, ts, "PUT", "/hold", `{"id":"a","camera":"c","from":99,"to":10}`); c != 400 {
		t.Fatalf("from>=to: got %d want 400", c)
	}
	if c := do(t, ts, "PUT", "/hold", `{"id":"BAD","camera":"c","from":1,"to":2}`); c != 400 {
		t.Fatalf("bad id: got %d want 400", c)
	}

	if c := do(t, ts, "DELETE", "/hold/a", ""); c != 200 {
		t.Fatalf("delete: got %d", c)
	}
	if c := do(t, ts, "DELETE", "/hold/a", ""); c != 404 {
		t.Fatalf("delete missing: got %d want 404", c)
	}
}

func TestDeletionFreesOldestFirst(t *testing.T) {
	srv, ts, video, _ := newServer(t, "2000000000000", 100)
	putPolicy(t, ts, 1000, map[string]any{"min": 0, "max": 1000000})

	// two ended-long segments; oldest must go first, then stop at reserve.
	mkSeg(t, video, "a", 1000000000100, 1000, 2000) // oldest, big
	mkSeg(t, video, "a", 1000000000200, 1000, 2000) // newer, kept

	srv.refresh()

	if exists(filepath.Join(video, "a", "0001000000001-1000.mp4")) {
		t.Fatal("oldest segment should be deleted")
	}
	if !exists(filepath.Join(video, "a", "0001000000002-1000.mp4")) {
		t.Fatal("newer segment should be kept")
	}
}

func TestHeldNotDeleted(t *testing.T) {
	srv, ts, video, _ := newServer(t, "2000000000000", 100)
	putPolicy(t, ts, 1000, map[string]any{"min": 0, "max": 1000000})
	if c := do(t, ts, "PUT", "/hold", `{"id":"h","camera":"a","from":0,"to":10000000000000}`); c != 200 {
		t.Fatalf("put hold: got %d", c)
	}
	mkSeg(t, video, "a", 1000000000100, 1000, 2000) // overlaps hold, must survive
	mkSeg(t, video, "a", 1000000000200, 1000, 2000) // also overlaps

	srv.refresh()

	if !exists(filepath.Join(video, "a", "0001000000001-1000.mp4")) {
		t.Fatal("held segment must survive")
	}
	if !exists(filepath.Join(video, "a", "0001000000002-1000.mp4")) {
		t.Fatal("held segment must survive")
	}
}

func TestAgeDeletion(t *testing.T) {
	srv, ts, video, _ := newServer(t, "2000000000000", 1<<50)
	putPolicy(t, ts, 1000, map[string]any{"min": 0, "max": 1000}) // big free: no space rule

	mkSeg(t, video, "a", 1000000000100, 1000, 100) // ended long ago -> delete
	mkSeg(t, video, "a", 1999999998000, 1000, 100) // ended ~1s ago -> keep

	srv.refresh()

	if exists(filepath.Join(video, "a", "0001000000001-1000.mp4")) {
		t.Fatal("over-max segment should be deleted")
	}
	if !exists(filepath.Join(video, "a", "1999999998000-1000.mp4")) {
		t.Fatal("recent segment should be kept")
	}
}

func TestClockCap(t *testing.T) {
	srv, ts, video, _ := newServer(t, "1000000000000000000", 1<<50)
	putPolicy(t, ts, 1000, map[string]any{"min": 0, "max": 1000})

	mkSeg(t, video, "a", 1000000000100, 1000, 100)  // old, delete
	mkSeg(t, video, "a", 1999000000100, 1000, 100)  // newest; cap keeps it

	srv.refresh()

	if exists(filepath.Join(video, "a", "0001000000001-1000.mp4")) {
		t.Fatal("old segment should be deleted")
	}
	if !exists(filepath.Join(video, "a", "1999000000100-1000.mp4")) {
		t.Fatal("clock cap must stop deleting the newest segment")
	}
}

func TestInvalidClockNoAge(t *testing.T) {
	srv, ts, video, _ := newServer(t, "not-a-number", 1<<50)
	putPolicy(t, ts, 1000, map[string]any{"min": 0, "max": 1000})
	mkSeg(t, video, "a", 1000000000100, 1000, 100) // would be over-max if clock were valid

	srv.refresh()

	if !exists(filepath.Join(video, "a", "0001000000001-1000.mp4")) {
		t.Fatal("invalid clock must disable age deletion")
	}
}

func TestDamagedRecords(t *testing.T) {
	video := t.TempDir()
	state := t.TempDir()
	clock := filepath.Join(t.TempDir(), "clock")
	os.WriteFile(clock, []byte("1000"), 0o644)
	// corrupt the policy log: a record whose checksum no longer matches.
	good := validRecord([]byte{opPolicy, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	good[len(good)-1] ^= 0xFF
	if err := os.WriteFile(filepath.Join(state, "records.log"), good, 0o644); err != nil {
		t.Fatal(err)
	}
	st := newStore(state)
	st.load()
	if !st.damaged {
		t.Fatal("expected damaged store")
	}
	srv := &server{store: st, videoDir: video, clockFile: clock, freeFn: func() int64 { return 1 << 40 }}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	// writes answered 503, reads still work (stopped)
	if c := do(t, ts, "PUT", "/policy", `{"reserve":0,"cameras":{"*":{"min":0,"max":1}}}`); c != 503 {
		t.Fatalf("damaged write: got %d want 503", c)
	}
	if c := do(t, ts, "GET", "/status", ""); c != 200 {
		t.Fatalf("status: got %d", c)
	}
}

func TestPowerCutSurvives(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	os.MkdirAll(state, 0o755)
	// first "process": answer a policy and a hold, each fsynced.
	s := newStore(state)
	s.mu.Lock()
	if err := s.writeLocked(encodePolicy(int64(10), map[string]camRule{"*": {0, 100}})); err != nil {
		t.Fatal(err)
	}
	h := hold{ID: "keep", Camera: "a", From: 0, To: 5000}
	if err := s.writeLocked(encodeHold(h)); err != nil {
		t.Fatal(err)
	}
	s.mu.Unlock()

	// restart: brand new store loads from disk.
	s2 := newStore(state)
	s2.load()
	if s2.damaged {
		t.Fatal("restart should not be damaged")
	}
	if !s2.hasPolicy {
		t.Fatal("policy must survive power cut")
	}
	got, ok := s2.holds["keep"]
	if !ok || got.To != 5000 {
		t.Fatal("hold must survive power cut")
	}
}
