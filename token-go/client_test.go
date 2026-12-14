package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestStandardClientRequests runs the handler behind a real TCP server and
// drives it with the standard library client, sending the body exactly as
// Python json.dumps writes it (spaces after ':' and ',') with normal headers.
func TestStandardClientRequests(t *testing.T) {
	f := newFixture(t)
	srv := httptest.NewServer(f.server)
	defer srv.Close()

	tok := f.token(f.ecKey, f.basePayload())
	body := fmt.Sprintf(`{"token": %q, "action": "view", "camera": "cam1"}`, tok)

	resp, err := http.Post(srv.URL+"/check", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("json.dumps-style body: got %d, want 200", resp.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out["sub"] != "user-1" {
		t.Fatalf("200 body: %v, want sub user-1", out)
	}

	// Same style, no matching grant -> 403.
	body = fmt.Sprintf(`{"token": %q, "action": "open", "camera": "cam1"}`, tok)
	resp.Body.Close()
	resp, err = http.Post(srv.URL+"/check", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("no grant: got %d, want 403", resp.StatusCode)
	}

	// A request with ordinary browser-ish headers, built as http.NewRequest
	// does, on the wrong path and method.
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/check", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "python-requests/2.32.3")
	resp.Body.Close()
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /check: got %d, want 405", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/other", nil)
	resp.Body.Close()
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /other: got %d, want 404", resp.StatusCode)
	}

	// Empty body and truncated JSON are 400, not a hang.
	for _, b := range []string{"", "{", `{"token": }`, `{"token": "x", "action": "y"}`} {
		req, _ = http.NewRequest(http.MethodPost, srv.URL+"/check", strings.NewReader(b))
		resp.Body.Close()
		resp, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("body %q: %v", b, err)
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("body %q: got %d (%s), want 400", b, resp.StatusCode, got)
		}
	}
}
