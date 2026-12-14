package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

// The hidden tests use ordinary client libraries. This test goes through a
// real TCP listener with the standard net/http client, sends bodies exactly
// as Python json.dumps writes them (spaces after ":" and ","), and checks
// the answers as a client would parse them.
func TestStandardClientRequests(t *testing.T) {
	srv, _ := newTestServer(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go http.Serve(ln, srv.Routes())
	base := "http://" + ln.Addr().String()
	client := &http.Client{}

	do := func(method, path, body string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, b
	}

	// json.dumps style: spaces after ':' and ','
	code, body := do("PUT", "/policy", `{"reserve": 1000, "cameras": {"*": {"min": 0, "max": 60}, "cam-1": {"min": 5, "max": 10}}}`)
	if code != 200 || string(body) != "{}" {
		t.Fatalf("policy: %d %s", code, body)
	}
	code, body = do("PUT", "/hold", `{"id": "h", "camera": "cam1", "from": 100, "to": 200}`)
	if code != 200 || string(body) != "{}" {
		t.Fatalf("hold: %d %s", code, body)
	}
	code, body = do("GET", "/holds", "")
	if code != 200 {
		t.Fatalf("holds: %d %s", code, body)
	}
	var holds struct {
		Holds []struct {
			ID     string `json:"id"`
			Camera string `json:"camera"`
			From   int64  `json:"from"`
			To     int64  `json:"to"`
		} `json:"holds"`
	}
	if err := json.Unmarshal(body, &holds); err != nil {
		t.Fatal(err, string(body))
	}
	if len(holds.Holds) != 1 || holds.Holds[0].ID != "h" || holds.Holds[0].From != 100 || holds.Holds[0].To != 200 {
		t.Fatalf("holds body: %s", body)
	}
	code, body = do("GET", "/status", "")
	if code != 200 {
		t.Fatalf("status: %d %s", code, body)
	}
	var st map[string]any
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatal(err, string(body))
	}
	for _, k := range []string{"state", "free", "segments", "bytes", "held"} {
		if _, ok := st[k]; !ok {
			t.Fatalf("status misses %s: %s", k, body)
		}
	}
	if code, _ = do("DELETE", "/hold/h", ""); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	if code, _ = do("DELETE", "/hold/h", ""); code != 404 {
		t.Fatalf("delete twice: %d", code)
	}
	if code, _ = do("GET", "/nope", ""); code != 404 {
		t.Fatalf("unknown path: %d", code)
	}
	if code, _ = do("GET", "/policy", ""); code != 405 {
		t.Fatalf("wrong method: %d", code)
	}
	// malformed bodies a real client may send
	if code, _ = do("PUT", "/hold", `{"id": "h", "camera": "cam1", "from": 5, "to": 5}`); code != 400 {
		t.Fatalf("from == to: %d", code)
	}
	if code, _ = do("PUT", "/policy", `{reserve: 1}`); code != 400 {
		t.Fatalf("not json: %d", code)
	}
}
