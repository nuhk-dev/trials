package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testClock = int64(1_700_000_000_000)

type testEnv struct {
	s        *Server
	video    string
	stateDir string
	clock    string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	e := &testEnv{
		video:    filepath.Join(dir, "video"),
		stateDir: filepath.Join(dir, "state"),
		clock:    filepath.Join(dir, "clock"),
	}
	os.MkdirAll(e.video, 0o755)
	os.MkdirAll(e.stateDir, 0o755)
	writeClock(t, e.clock, testClock)
	e.s = NewServer(e.video, e.stateDir, e.clock)
	return e
}

func (e *testEnv) restart(t *testing.T) *Server {
	t.Helper()
	return NewServer(e.video, e.stateDir, e.clock)
}

func writeClock(t *testing.T, path string, ms int64) {
	t.Helper()
	if err := os.WriteFile(path, []byte(fmt.Sprintf("%d\n", ms)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// addSeg creates a segment file of the given size.
func addSeg(t *testing.T, video, camera string, start, length, size int64) string {
	t.Helper()
	dir := filepath.Join(video, camera)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, fmt.Sprintf("%013d-%d.mp4", start, length))
	if err := os.WriteFile(p, make([]byte, size), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func segExists(video, camera, name string) bool {
	_, err := os.Stat(filepath.Join(video, camera, name))
	return err == nil
}

func segName(start, length int64) string {
	return fmt.Sprintf("%013d-%d.mp4", start, length)
}

func do(s *Server, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func mustStatus(t *testing.T, s *Server) statusResp {
	t.Helper()
	rec := do(s, "GET", "/status", "")
	if rec.Code != 200 {
		t.Fatalf("status code %d", rec.Code)
	}
	var st statusResp
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestStatusStoppedUntilPolicy(t *testing.T) {
	e := newTestEnv(t)
	if st := mustStatus(t, e.s); st.State != "stopped" {
		t.Fatalf("state %q", st.State)
	}
	rec := do(e.s, "PUT", "/policy", `{"reserve":10,"cameras":{"*":{"min":0,"max":100}}}`)
	if rec.Code != 200 {
		t.Fatalf("policy code %d: %s", rec.Code, rec.Body)
	}
	// status is cached up to 3s; force a fresh one
	e.s.mu.Lock()
	e.s.statusCache = nil
	e.s.mu.Unlock()
	if st := mustStatus(t, e.s); st.State != "ok" {
		t.Fatalf("state %q", st.State)
	}
}

func TestPolicyValidation(t *testing.T) {
	e := newTestEnv(t)
	ok := `{"reserve":0,"cameras":{"*":{"min":0,"max":0}}}`
	bad := []string{
		``,
		`{`,
		`[]`,
		`"x"`,
		`{"reserve":-1,"cameras":{"*":{"min":0,"max":0}}}`,
		`{"reserve":1.5,"cameras":{"*":{"min":0,"max":0}}}`,
		`{"reserve":1e3,"cameras":{"*":{"min":0,"max":0}}}`,
		`{"cameras":{"*":{"min":0,"max":0}}}`,
		`{"reserve":0,"cameras":{}}`,
		`{"reserve":0,"cameras":{"cam1":{"min":0,"max":1}}}`,
		`{"reserve":0,"cameras":{"*":{"min":1,"max":0}}}`,
		`{"reserve":0,"cameras":{"*":{"min":0}}}`,
		`{"reserve":0,"cameras":{"*":{"min":-1,"max":5}}}`,
		`{"reserve":0,"cameras":{"*":{"min":0,"max":0},"BAD CAM":{"min":0,"max":1}}}`,
		`{"reserve":0,"cameras":{"*":{"min":0,"max":0},"x":{"min":"0","max":1}}}`,
		`{"reserve":0,"cameras":{"*":{"min":0,"max":0}}} {"reserve":1,"cameras":{"*":{"min":0,"max":0}}}`,
	}
	for _, b := range bad {
		if rec := do(e.s, "PUT", "/policy", b); rec.Code != 400 {
			t.Errorf("body %q -> %d want 400", b, rec.Code)
		}
	}
	if rec := do(e.s, "PUT", "/policy", ok); rec.Code != 200 {
		t.Fatalf("good body -> %d", rec.Code)
	}
}

func TestMethodAndPaths(t *testing.T) {
	e := newTestEnv(t)
	type tc struct{ method, path string; want int }
	for _, c := range []tc{
		{"GET", "/policy", 405},
		{"POST", "/policy", 405},
		{"DELETE", "/policy", 405},
		{"POST", "/hold", 405},
		{"GET", "/hold", 405},
		{"PUT", "/hold/x", 405},
		{"GET", "/hold/x", 405},
		{"POST", "/holds", 405},
		{"PUT", "/status", 405},
		{"DELETE", "/hold", 405},
		{"GET", "/nope", 404},
		{"POST", "/", 404},
	} {
		rec := do(e.s, c.method, c.path, "")
		if rec.Code != c.want {
			t.Errorf("%s %s -> %d want %d", c.method, c.path, rec.Code, c.want)
		}
	}
}

func TestHoldCRUD(t *testing.T) {
	e := newTestEnv(t)
	h1 := `{"id":"b-hold","camera":"cam1","from":100,"to":200}`
	h1same := `{"camera":"cam1","from":100,"to":200,"id":"b-hold"}`
	h1diff := `{"id":"b-hold","camera":"cam1","from":100,"to":201}`
	h0 := `{"id":"a-hold","camera":"cam2","from":0,"to":1}`
	bad := []string{
		`{"id":"BAD ID","camera":"cam1","from":100,"to":200}`,
		`{"id":"x1","camera":"Cam","from":100,"to":200}`,
		`{"id":"x1","camera":"cam1","from":200,"to":200}`,
		`{"id":"x1","camera":"cam1","from":201,"to":200}`,
		`{"id":"x1","camera":"cam1","from":-5,"to":200}`,
		`{"id":"x1","camera":"cam1","to":200}`,
		`{"camera":"cam1","from":100,"to":200}`,
		`{"id":"x1","camera":"cam1","from":100,"to":200.5}`,
	}
	for _, b := range bad {
		if rec := do(e.s, "PUT", "/hold", b); rec.Code != 400 {
			t.Errorf("hold %q -> %d want 400", b, rec.Code)
		}
	}
	if rec := do(e.s, "PUT", "/hold", h1); rec.Code != 200 {
		t.Fatalf("h1 %d", rec.Code)
	}
	if rec := do(e.s, "PUT", "/hold", h1same); rec.Code != 200 {
		t.Fatalf("same hold %d", rec.Code)
	}
	if rec := do(e.s, "PUT", "/hold", h1diff); rec.Code != 409 {
		t.Fatalf("diff hold %d", rec.Code)
	}
	if rec := do(e.s, "PUT", "/hold", h0); rec.Code != 200 {
		t.Fatalf("h0 %d", rec.Code)
	}
	// 409 changed nothing
	rec := do(e.s, "GET", "/holds", "")
	var out struct {
		Holds []Hold `json:"holds"`
	}
	json.Unmarshal(rec.Body.Bytes(), &out)
	if len(out.Holds) != 2 || out.Holds[0].ID != "a-hold" || out.Holds[1].To != 200 {
		t.Fatalf("holds %v", out.Holds)
	}
	if rec := do(e.s, "DELETE", "/hold/a-hold", ""); rec.Code != 200 {
		t.Fatalf("delete %d", rec.Code)
	}
	if rec := do(e.s, "DELETE", "/hold/a-hold", ""); rec.Code != 404 {
		t.Fatalf("delete again %d", rec.Code)
	}
	if rec := do(e.s, "DELETE", "/hold/zzz", ""); rec.Code != 404 {
		t.Fatalf("delete missing %d", rec.Code)
	}
}

func TestDurabilityAcrossRestart(t *testing.T) {
	e := newTestEnv(t)
	do(e.s, "PUT", "/policy", `{"reserve":123,"cameras":{"*":{"min":1,"max":2},"cam1":{"min":3,"max":9}}}`)
	do(e.s, "PUT", "/hold", `{"id":"h1","camera":"cam1","from":5,"to":9}`)
	s2 := e.restart(t)
	if s2.damaged {
		t.Fatal("damaged after restart")
	}
	rec := do(s2, "GET", "/holds", "")
	if !strings.Contains(rec.Body.String(), `"h1"`) {
		t.Fatalf("hold lost: %s", rec.Body)
	}
	s2.mu.Lock()
	pol := s2.policy
	s2.mu.Unlock()
	if pol == nil || pol.Reserve != 123 || pol.Cameras["cam1"].Max != 9 || pol.Cameras["*"].Max != 2 {
		t.Fatalf("policy lost: %+v", pol)
	}
}

// ---- damaged records ----

func TestDamagedState(t *testing.T) {
	corrupt := map[string]func(b []byte) []byte{
		"byte flip":  func(b []byte) []byte { b[len(b)/2] ^= 1; return b },
		"missing end": func(b []byte) []byte { return b[:len(b)-1] },
		"emptied":    func(b []byte) []byte { return []byte{} },
	}
	for name, f := range corrupt {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			do(e.s, "PUT", "/policy", `{"reserve":0,"cameras":{"*":{"min":0,"max":0}}}`)
			pf := filepath.Join(e.stateDir, "policy.json")
			b, _ := os.ReadFile(pf)
			want := f(b)
			os.WriteFile(pf, want, 0o644)

			s2 := e.restart(t)
			if !s2.damaged {
				t.Fatal("expected damaged")
			}
			if st := mustStatus(t, s2); st.State != "stopped" {
				t.Fatalf("state %q", st.State)
			}
			if rec := do(s2, "PUT", "/hold", `{"id":"h","camera":"c1","from":0,"to":1}`); rec.Code != 503 {
				t.Fatalf("hold -> %d want 503", rec.Code)
			}
			if rec := do(s2, "PUT", "/policy", `{"reserve":0,"cameras":{"*":{"min":0,"max":0}}}`); rec.Code != 503 {
				t.Fatalf("policy -> %d want 503", rec.Code)
			}
			if rec := do(s2, "DELETE", "/hold/h", ""); rec.Code != 503 {
				t.Fatalf("delete -> %d want 503", rec.Code)
			}
			// damaged records left exactly as they were
			got, _ := os.ReadFile(pf)
			if string(got) != string(want) {
				t.Fatal("damaged file was modified")
			}
			// and a stop keeps deleting nothing
			addSeg(t, e.video, "c1", testClock-10*60*1000, 1000, 10)
			s2.sweep()
			if !segExists(e.video, "c1", segName(testClock-10*60*1000, 1000)) {
				t.Fatal("segment deleted while damaged")
			}
		})
	}
}

func TestNoPolicyNoDelete(t *testing.T) {
	e := newTestEnv(t)
	start := testClock - 24*3600*1000
	p := addSeg(t, e.video, "c1", start, 1000, 10)
	// force space short too
	e.s.mu.Lock()
	e.s.policy = nil
	e.s.mu.Unlock()
	e.s.sweep()
	if _, err := os.Stat(p); err != nil {
		t.Fatal("deleted without policy")
	}
}

func TestStateDiskFull507(t *testing.T) {
	e := newTestEnv(t)
	// first write works
	if rec := do(e.s, "PUT", "/policy", `{"reserve":0,"cameras":{"*":{"min":0,"max":0}}}`); rec.Code != 200 {
		t.Fatalf("first policy %d", rec.Code)
	}
	os.Chmod(e.stateDir, 0o500)
	defer os.Chmod(e.stateDir, 0o700)
	if rec := do(e.s, "PUT", "/hold", `{"id":"h","camera":"c1","from":0,"to":1}`); rec.Code != 507 {
		t.Fatalf("hold -> %d want 507", rec.Code)
	}
	if rec := do(e.s, "GET", "/holds", ""); strings.Contains(rec.Body.String(), `"h"`) {
		t.Fatal("507 changed state")
	}
	os.Chmod(e.stateDir, 0o700)
	if rec := do(e.s, "PUT", "/hold", `{"id":"h","camera":"c1","from":0,"to":1}`); rec.Code != 200 {
		t.Fatalf("after space back -> %d want 200", rec.Code)
	}
	s2 := e.restart(t)
	if rec := do(s2, "GET", "/holds", ""); !strings.Contains(rec.Body.String(), `"h"`) {
		t.Fatalf("hold lost after 507 recovery: %s", rec.Body)
	}
}

func TestStatusCounts(t *testing.T) {
	e := newTestEnv(t)
	do(e.s, "PUT", "/policy", `{"reserve":0,"cameras":{"*":{"min":0,"max":100000}}}`)
	do(e.s, "PUT", "/hold", `{"id":"h","camera":"c1","from":5000,"to":9000}`)

	addSeg(t, e.video, "c1", 5000, 1000, 100)  // held: [5000,6000) overlaps [5000,9000)
	addSeg(t, e.video, "c1", 1000, 1000, 200)  // not held
	addSeg(t, e.video, "c2", 5500, 1000, 300)  // not held (other camera)
	// non-segments that must be ignored:
	os.WriteFile(filepath.Join(e.video, "c1", "junk.tmp"), make([]byte, 50), 0o644)
	os.WriteFile(filepath.Join(e.video, "c1", segName(100, 70000)), make([]byte, 50), 0o644) // length too big
	os.MkdirAll(filepath.Join(e.video, "c1", "sub"), 0o755)

	st := mustStatus(t, e.s)
	if st.Segments != 3 || st.Bytes != 600 || st.Held != 1 {
		t.Fatalf("counts %+v", st)
	}
	if st.Free <= 0 {
		t.Fatalf("free %d", st.Free)
	}
	if st.State != "ok" {
		t.Fatalf("state %q", st.State)
	}
}

func TestStatusShortState(t *testing.T) {
	e := newTestEnv(t)
	free, ok := diskFree(e.video)
	if !ok {
		t.Skip("statfs unavailable")
	}
	do(e.s, "PUT", "/policy", fmt.Sprintf(`{"reserve":%d,"cameras":{"*":{"min":0,"max":100000}}}`, free+1))
	st := mustStatus(t, e.s)
	if st.State != "short" {
		t.Fatalf("state %q want short", st.State)
	}
}

func TestScanIgnoresLinks(t *testing.T) {
	e := newTestEnv(t)
	do(e.s, "PUT", "/policy", `{"reserve":0,"cameras":{"*":{"min":0,"max":0}}}`)
	// a symlinked segment and a symlinked camera dir must never count or be deleted
	real := filepath.Join(t.TempDir(), segName(testClock, 1000))
	os.WriteFile(real, make([]byte, 10), 0o644)
	os.MkdirAll(filepath.Join(e.video, "c1"), 0o755)
	os.Symlink(real, filepath.Join(e.video, "c1", segName(testClock, 1000)))

	otherCam := t.TempDir()
	os.MkdirAll(filepath.Join(otherCam, "cam"), 0o755)
	os.WriteFile(filepath.Join(otherCam, "cam", segName(testClock, 1000)), make([]byte, 10), 0o644)
	os.Symlink(otherCam, filepath.Join(e.video, "linked-cam"))

	st := mustStatus(t, e.s)
	if st.Segments != 0 || st.Bytes != 0 {
		t.Fatalf("counts after links: %+v", st)
	}
	// force space-short; sweep must leave every link and its target alone
	free, _ := diskFree(e.video)
	e.s.mu.Lock()
	e.s.policy.Reserve = free + 1
	e.s.mu.Unlock()
	e.s.sweep()
	if _, err := os.Stat(real); err != nil {
		t.Fatal("symlink target deleted")
	}
	if _, err := os.Stat(filepath.Join(otherCam, "cam", segName(testClock, 1000))); err != nil {
		t.Fatal("segment in symlinked camera deleted")
	}
}
