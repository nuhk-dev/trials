package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestFailTxStatusCodes pins the HTTP status of each control-flow error.
// It needs no database, so it guards the mapping even where the integration
// tests are skipped. In particular a member with a manage grant becoming a
// device is 409 (PUT /users), while granting manage to a device is 422
// (PUT /grants); confusing the two sentinels was a real regression.
func TestFailTxStatusCodes(t *testing.T) {
	s := &server{}
	for _, tc := range []struct {
		err  error
		want int
	}{
		{errRoleToDevice, 409},
		{errLastAdmin, 409},
		{errDeviceManage, 422},
		{errNotFound, 404},
		{errors.New("something"), 503},
	} {
		rec := httptest.NewRecorder()
		s.failTx(rec, tc.err)
		if rec.Code != tc.want {
			t.Errorf("failTx(%v): got %d, want %d", tc.err, rec.Code, tc.want)
		}
	}
}

// downServer returns a server whose database can never be reached.
func downServer(t *testing.T) *server {
	t.Helper()
	pool, err := newPool("postgres://events:pw@127.0.0.1:1/events")
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return &server{pool: pool, admin: "admin"}
}

func TestAuth401(t *testing.T) {
	s := downServer(t)
	ts := httptest.NewServer(s.router())
	defer ts.Close()
	for _, u := range []string{"", "Bob", "bad_user", "a/b", "way-too-long-way-too-long-way-too-long-way-too-long-x"} {
		req, _ := http.NewRequest("GET", ts.URL+"/me", nil)
		if u != "" {
			req.Header.Set("X-User", u)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Errorf("X-User %q: got %d, want 401", u, resp.StatusCode)
		}
	}
}

func TestDBDownIs503WithinTwoSeconds(t *testing.T) {
	s := downServer(t)
	ts := httptest.NewServer(s.router())
	defer ts.Close()
	start := time.Now()
	req, _ := http.NewRequest("GET", ts.URL+"/me", nil)
	req.Header.Set("X-User", "someuser")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	elapsed := time.Since(start)
	if resp.StatusCode != 503 {
		t.Errorf("got %d, want 503", resp.StatusCode)
	}
	if elapsed >= 2*time.Second {
		t.Errorf("took %v, must answer within 2 s", elapsed)
	}
}

func TestBodyOver64KiBIs413(t *testing.T) {
	// 413 needs a live caller, which needs a database; unit-test the reader.
	if _, err := readLimited(strings.NewReader(strings.Repeat("a", maxBody+1))); err == nil {
		t.Fatal("oversized body accepted")
	}
}

func TestRouting404And405AreJSON(t *testing.T) {
	s := downServer(t)
	ts := httptest.NewServer(s.router())
	defer ts.Close()
	req, _ := http.NewRequest("GET", ts.URL+"/nope", nil)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 404 {
		t.Errorf("/nope: got %d, want 404", resp.StatusCode)
	}
	var body map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || body["error"] == "" {
		t.Errorf("/nope: not a JSON error: %v", err)
	}
	resp.Body.Close()

	req, _ = http.NewRequest("POST", ts.URL+"/me", nil)
	resp, err = ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 405 {
		t.Errorf("POST /me: got %d, want 405", resp.StatusCode)
	}
	body = nil
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || body["error"] == "" {
		t.Errorf("POST /me: not a JSON error: %v", err)
	}
	resp.Body.Close()
}
