package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func newTestServer(t *testing.T) (*Server, *Config) {
	t.Helper()
	cfg := &Config{
		Port:      "0",
		VideoDir:  t.TempDir(),
		StateDir:  t.TempDir(),
		ClockFile: filepath.Join(t.TempDir(), "clock"),
	}
	if err := os.WriteFile(cfg.ClockFile, []byte("1700000000000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return NewServer(*cfg), cfg
}

func call(s *Server, method, path, body string) (int, string) {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	w := httptest.NewRecorder()
	s.Routes().ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

const goodPolicy = `{"reserve":1000,"cameras":{"*":{"min":0,"max":60},"cam-1":{"min":5,"max":10}}}`

func TestPolicyValidation(t *testing.T) {
	srv, _ := newTestServer(t)
	cases := []struct {
		body string
		want int
	}{
		{goodPolicy, 200},
		{`{"reserve":0,"cameras":{"*":{"min":0,"max":0}}}`, 200},
		{`{"reserve":0,"cameras":{"*":{"min":0,"max":10},"a-b":{"min":5,"max":10}}}`, 200},
		{`{"cameras":{"*":{"min":0,"max":1}}}`, 400},                                        // no reserve
		{`{"reserve":-1,"cameras":{"*":{"min":0,"max":1}}}`, 400},                           // negative reserve
		{`{"reserve":1.5,"cameras":{"*":{"min":0,"max":1}}}`, 400},                          // not an integer
		{`{"reserve":"10","cameras":{"*":{"min":0,"max":1}}}`, 400},                         // not a number
		{`{"reserve":1,"cameras":{}}`, 400},                                                 // missing *
		{`{"reserve":1,"cameras":{"*":{"min":5,"max":4}}}`, 400},                            // min > max
		{`{"reserve":1,"cameras":{"*":{"min":-1,"max":4}}}`, 400},                           // negative min
		{`{"reserve":1,"cameras":{"*":{"max":4}}}`, 400},                                    // missing min
		{`{"reserve":1,"cameras":{"Cam":{"min":0,"max":1},"*":{"min":0,"max":1}}}`, 400},    // bad camera name
		{`{"reserve":1,"cameras":{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":{"min":0,"max":1},"*":{"min":0,"max":1}}}`, 400}, // 41 chars
		{`{"reserve":1,"cameras":{"*":{"min":0,"max":1}}}extra`, 400},                       // trailing garbage
		{`{"reserve":1,"cameras":{"*":{"min":0,"max":1}},"extra":2}`, 400},                  // unknown field
		{`not json`, 400},
		{``, 400},
	}
	for i, c := range cases {
		code, _ := call(srv, "PUT", "/policy", c.body)
		if code != c.want {
			t.Errorf("case %d %s: got %d want %d", i, c.body, code, c.want)
		}
	}
}

func TestPutPolicyResponseEmpty(t *testing.T) {
	srv, _ := newTestServer(t)
	code, body := call(srv, "PUT", "/policy", goodPolicy)
	if code != 200 || body != "{}" {
		t.Fatalf("got %d %q", code, body)
	}
}

func TestHoldLifecycle(t *testing.T) {
	srv, _ := newTestServer(t)
	h1 := `{"id":"h-2","camera":"cam1","from":100,"to":200}`
	h2 := `{"id":"a1","camera":"cam2","from":0,"to":99}`
	if code, _ := call(srv, "PUT", "/hold", h1); code != 200 {
		t.Fatalf("put h1: %d", code)
	}
	if code, _ := call(srv, "PUT", "/hold", h1); code != 200 {
		t.Fatalf("same again: %d", code)
	}
	diff := `{"id":"h-2","camera":"cam1","from":100,"to":201}`
	if code, _ := call(srv, "PUT", "/hold", diff); code != 409 {
		t.Fatalf("changed same id: %d", code)
	}
	if code, _ := call(srv, "PUT", "/hold", h2); code != 200 {
		t.Fatalf("put h2: %d", code)
	}
	// validation
	bad := []string{
		`{"id":"Bad","camera":"cam1","from":1,"to":2}`,
		`{"id":"h","camera":"Cam","from":1,"to":2}`,
		`{"id":"h","camera":"cam1","from":5,"to":5}`,
		`{"id":"h","camera":"cam1","from":5,"to":4}`,
		`{"id":"h","camera":"cam1","from":-1,"to":4}`,
		`{"id":"h","camera":"cam1","from":1.5,"to":4}`,
		`{"id":"h","camera":"cam1","to":4}`,
		`{"camera":"cam1","from":1,"to":2}`,
	}
	for _, b := range bad {
		if code, _ := call(srv, "PUT", "/hold", b); code != 400 {
			t.Errorf("bad hold %s: %d", b, code)
		}
	}
	code, body := call(srv, "GET", "/holds", "")
	if code != 200 {
		t.Fatal(code)
		}
	var out struct {
		Holds []Hold `json:"holds"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err, body)
	}
	if len(out.Holds) != 2 || out.Holds[0].ID != "a1" || out.Holds[1].ID != "h-2" {
		t.Fatalf("sorted list: %s", body)
	}
	if code, _ := call(srv, "DELETE", "/hold/a1", ""); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	if code, _ := call(srv, "DELETE", "/hold/a1", ""); code != 404 {
		t.Fatalf("delete twice: %d", code)
	}
	code, body = call(srv, "GET", "/holds", "")
	if code != 200 || !strings.Contains(body, "h-2") || strings.Contains(body, "a1") {
		t.Fatalf("after delete: %d %s", code, body)
	}
}

func TestHoldsEmptyArray(t *testing.T) {
	srv, _ := newTestServer(t)
	code, body := call(srv, "GET", "/holds", "")
	if code != 200 || body != `{"holds":[]}` {
		t.Fatalf("%d %s", code, body)
	}
}

func TestRouting(t *testing.T) {
	srv, _ := newTestServer(t)
	cases := []struct {
		method, path string
		want         int
	}{
		{"GET", "/status", 200},
		{"GET", "/holds", 200},
		{"GET", "/policy", 405},
		{"PUT", "/status", 405},
		{"DELETE", "/holds", 405},
		{"GET", "/hold/x", 405},
		{"POST", "/policy", 405},
		{"GET", "/nope", 404},
		{"DELETE", "/nope", 404},
		{"GET", "/hold/x/y", 404},
		{"GET", "/", 404},
	}
	for _, c := range cases {
		code, _ := call(srv, c.method, c.path, "")
		if code != c.want {
			t.Errorf("%s %s: got %d want %d", c.method, c.path, code, c.want)
		}
	}
}

func TestStatusFields(t *testing.T) {
	srv, cfg := newTestServer(t)
	mkSeg(t, cfg.VideoDir, "cam1", 1_700_000_000_000, 1000, 10)
	mkSeg(t, cfg.VideoDir, "cam1", 1_700_000_010_000, 1000, 20)
	call(srv, "PUT", "/policy", `{"reserve":0,"cameras":{"*":{"min":0,"max":60}}}`)
	call(srv, "PUT", "/hold", `{"id":"h","camera":"cam1","from":1700000000500,"to":1700000001500}`)
	srv.cycle()
	code, body := call(srv, "GET", "/status", "")
	if code != 200 {
		t.Fatal(code)
	}
	var st map[string]any
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatal(err, body)
	}
	for _, k := range []string{"state", "free", "segments", "bytes", "held"} {
		if _, ok := st[k]; !ok {
			t.Fatalf("missing %s in %s", k, body)
		}
	}
	if st["state"] != "ok" || st["segments"].(float64) != 2 || st["bytes"].(float64) != 30 || st["held"].(float64) != 1 {
		t.Fatalf("status: %s", body)
	}
}

func TestStatusStateStoppedAndShort(t *testing.T) {
	srv, _ := newTestServer(t)
	code, body := call(srv, "GET", "/status", "")
	if code != 200 {
		t.Fatal(code)
	}
	if !strings.Contains(body, `"state":"stopped"`) {
		t.Fatalf("no policy yet must be stopped: %s", body)
	}
	// huge reserve -> short (tmp dirs have real free space, not 2^60)
	call(srv, "PUT", "/policy", `{"reserve":1152921504606846976,"cameras":{"*":{"min":0,"max":60}}}`)
	srv.cycle()
	_, body = call(srv, "GET", "/status", "")
	if !strings.Contains(body, `"state":"short"`) {
		t.Fatalf("reserve above free must be short: %s", body)
	}
	call(srv, "PUT", "/policy", `{"reserve":0,"cameras":{"*":{"min":0,"max":60}}}`)
	srv.cycle()
	_, body = call(srv, "GET", "/status", "")
	if !strings.Contains(body, `"state":"ok"`) {
		t.Fatalf("free above reserve must be ok: %s", body)
	}
}

func TestDiskFull507ThenRecovers(t *testing.T) {
	srv, _ := newTestServer(t)
	orig := persist
	persist = func(dir, path string, data []byte) error { return syscall.ENOSPC }
	code, _ := call(srv, "PUT", "/policy", goodPolicy)
	if code != 507 {
		t.Fatalf("disk full: %d", code)
	}
	pol, _ := srv.store.Snapshot()
	if pol != nil {
		t.Fatal("507 must change nothing")
	}
	code, _ = call(srv, "PUT", "/hold", `{"id":"h","camera":"c","from":1,"to":2}`)
	if code != 507 {
		t.Fatalf("disk full hold: %d", code)
	}
	if len(srv.store.HoldsList()) != 0 {
		t.Fatal("507 must change nothing (holds)")
	}
	// space returns -> works again, no restart
	persist = orig
	if code, _ = call(srv, "PUT", "/policy", goodPolicy); code != 200 {
		t.Fatalf("after recovery: %d", code)
	}
}

func TestDamagedStateServer(t *testing.T) {
	cfg := &Config{
		Port:      "0",
		VideoDir:  t.TempDir(),
		StateDir:  t.TempDir(),
		ClockFile: filepath.Join(t.TempDir(), "clock"),
	}
	os.WriteFile(cfg.ClockFile, []byte("1700000000000\n"), 0o644)
	if err := os.WriteFile(filepath.Join(cfg.StateDir, "state.json"), []byte{1, 2, 3}, 0o644); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(*cfg)
	if code, _ := call(srv, "PUT", "/policy", goodPolicy); code != 503 {
		t.Fatalf("damaged change: %d", code)
	}
	if code, _ := call(srv, "PUT", "/hold", `{"id":"h","camera":"c","from":1,"to":2}`); code != 503 {
		t.Fatalf("damaged hold: %d", code)
	}
	if code, _ := call(srv, "DELETE", "/hold/h", ""); code != 503 {
		t.Fatalf("damaged delete: %d", code)
	}
	_, body := call(srv, "GET", "/status", "")
	if !strings.Contains(body, `"state":"stopped"`) {
		t.Fatalf("damaged status: %s", body)
	}
	// damaged file untouched
	data, _ := os.ReadFile(filepath.Join(cfg.StateDir, "state.json"))
	if string(data) != "\x01\x02\x03" {
		t.Fatalf("damaged file must be left as it is: %q", data)
	}
	// the service still serves reads
	if code, _ := call(srv, "GET", "/holds", ""); code != 200 {
		t.Fatalf("reads while damaged: %d", code)
	}
}

func TestDurabilityAcrossRestart(t *testing.T) {
	srv, cfg := newTestServer(t)
	call(srv, "PUT", "/policy", goodPolicy)
	call(srv, "PUT", "/hold", `{"id":"h1","camera":"cam1","from":10,"to":20}`)
	srv2 := NewServer(*cfg)
	code, body := call(srv2, "GET", "/holds", "")
	if code != 200 || !strings.Contains(body, `"h1"`) {
		t.Fatalf("holds after restart: %d %s", code, body)
	}
	srv2.cycle()
	_, body = call(srv2, "GET", "/status", "")
	if !strings.Contains(body, `"state":"ok"`) {
		t.Fatalf("policy after restart: %s", body)
	}
}
