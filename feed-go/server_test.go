package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestServer() *httpServer { return newServer(newFakeStore()) }

func do(t *testing.T, h *httpServer, method, path, body string) (int, string) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rdr)
	rr := httptest.NewRecorder()
	h.handler(rr, req)
	res := rr.Result()
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestHTTPPutThenSince(t *testing.T) {
	h := newTestServer()
	status, body := do(t, h, http.MethodPost, "/put", `{"id":"a","data":"hello","key":"k"}`)
	if status != 200 {
		t.Fatalf("put status %d body %s", status, body)
	}
	if !strings.Contains(body, `"n":1`) {
		t.Fatalf("put body %s", body)
	}
	status, body = do(t, h, http.MethodGet, "/since?n=0", "")
	if status != 200 {
		t.Fatalf("since status %d", status)
	}
	if !strings.Contains(body, `"op":"put"`) || !strings.Contains(body, `"data":"hello"`) {
		t.Fatalf("since body %s", body)
	}
	if !strings.Contains(body, `"last":1`) {
		t.Fatalf("since body missing last %s", body)
	}
}

func TestHTTPValidation(t *testing.T) {
	h := newTestServer()
	cases := []struct {
		name, method, path, body string
		want                     int
	}{
		{"empty id", http.MethodPost, "/put", `{"id":"","data":"d","key":"k"}`, 400},
		{"id too long", http.MethodPost, "/put", `{"id":"`+strings.Repeat("x", 201)+`","data":"d","key":"k"}`, 400},
		{"empty key", http.MethodPost, "/put", `{"id":"a","data":"d","key":""}`, 400},
		{"data too long", http.MethodPost, "/put", `{"id":"a","data":"`+strings.Repeat("x", 32769)+`","key":"k"}`, 413},
		{"bad json", http.MethodPost, "/put", `{not json`, 400},
		{"missing data", http.MethodPost, "/put", `{"id":"a","key":"k"}`, 400},
		{"remove missing id", http.MethodPost, "/remove", `{"id":"nope","key":"k"}`, 404},
		{"since missing n", http.MethodGet, "/since?limit=5", "", 400},
		{"since bad limit", http.MethodGet, "/since?n=0&limit=0", "", 400},
		{"since limit too big", http.MethodGet, "/since?n=0&limit=1001", "", 400},
		{"since bad wait", http.MethodGet, "/since?n=0&wait_ms=99999", "", 400},
		{"since non-int n", http.MethodGet, "/since?n=abc", "", 400},
	}
	for _, c := range cases {
		status, _ := do(t, h, c.method, c.path, c.body)
		if status != c.want {
			t.Fatalf("%s: %s %s got %d want %d", c.name, c.method, c.path, status, c.want)
		}
	}
}

func TestHTTPRouting(t *testing.T) {
	h := newTestServer()
	if status, _ := do(t, h, http.MethodGet, "/unknown", ""); status != 404 {
		t.Fatalf("unknown path: got %d want 404", status)
	}
	if status, _ := do(t, h, http.MethodGet, "/put", ""); status != 405 {
		t.Fatalf("put wrong method: got %d want 405", status)
	}
	if status, _ := do(t, h, http.MethodPost, "/since?n=0", ""); status != 405 {
		t.Fatalf("since wrong method: got %d want 405", status)
	}
	if status, _ := do(t, h, http.MethodGet, "/remove", ""); status != 405 {
		t.Fatalf("remove wrong method: got %d want 405", status)
	}
}

func TestHTTPRetryIdempotent(t *testing.T) {
	h := newTestServer()
	s1, _ := do(t, h, http.MethodPost, "/put", `{"id":"a","data":"d","key":"same"}`)
	s2, _ := do(t, h, http.MethodPost, "/put", `{"id":"a","data":"d","key":"same"}`)
	if s1 != s2 {
		t.Fatalf("retry differs: %d vs %d", s1, s2)
	}
	// Different request, same key -> 409.
	if status, _ := do(t, h, http.MethodPost, "/put", `{"id":"a","data":"DIFF","key":"same"}`); status != 409 {
		t.Fatalf("conflict retry: got %d want 409", status)
	}
	// Exactly one change exists.
	status, body := do(t, h, http.MethodGet, "/since?n=0&limit=1000", "")
	if !strings.Contains(body, `"last":1`) {
		t.Fatalf("retry added changes: %s", body)
	}
	_ = status
}

func TestHTTPRemoveShape(t *testing.T) {
	h := newTestServer()
	do(t, h, http.MethodPost, "/put", `{"id":"x","data":"v","key":"k1"}`)
	status, body := do(t, h, http.MethodPost, "/remove", `{"id":"x","key":"k2"}`)
	if status != 200 {
		t.Fatalf("remove status %d body %s", status, body)
	}
	status, sinceBody := do(t, h, http.MethodGet, "/since?n=0&limit=1000", "")
	if status != 200 {
		t.Fatalf("since status %d", status)
	}
	if !strings.Contains(sinceBody, `"op":"remove"`) {
		t.Fatalf("remove op missing: %s", sinceBody)
	}
	// The remove change must not carry a data field.
	idx := strings.Index(sinceBody, `"op":"remove"`)
	seg := sinceBody[idx:]
	if strings.Contains(seg[:min(len(seg), 60)], `"data"`) {
		t.Fatalf("remove change carried data: %s", seg)
	}
}
