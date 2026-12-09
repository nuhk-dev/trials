package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestServer(t *testing.T) (*hub, string) {
	t.Helper()
	h := newHub()
	srv := httptest.NewServer(h.handler())
	t.Cleanup(srv.Close)
	return h, srv.URL
}

func TestHTTPValidation(t *testing.T) {
	_, url := newTestServer(t)
	cases := []struct {
		method, path, body string
		want               int
	}{
		{"POST", "/publish", `{"topic":"a","data":"x"}`, 200},
		{"POST", "/publish", `{}`, 400},
		{"POST", "/publish", `not json`, 400},
		{"POST", "/publish", `{"topic":"", "data":""}`, 400},
		{"POST", "/publish", `{"topic":"BAD","data":""}`, 400},
		{"POST", "/publish", `{"topic":"has space","data":""}`, 400},
		{"POST", "/publish", `{"topic":"` + strings.Repeat("a", 61) + `","data":""}`, 400},
		{"POST", "/publish", `{"topic":"ok.-1","data":"` + strings.Repeat("x", 16384) + `"}`, 200},
		{"POST", "/publish", `{"topic":"ok","data":"` + strings.Repeat("x", 16385) + `"}`, 413},
		{"POST", "/publish", `{"topic":"ok","data":"` + strings.Repeat("é", 16385) + `"}`, 413},
		{"POST", "/publish", `{"topic":"ok"}`, 400},
		{"GET", "/publish", "", 405},
		{"GET", "/stats", "", 200},
		{"POST", "/stats", "", 405},
		{"GET", "/nope", "", 404},
		{"POST", "/ws", "", 405},
	}
	for i, c := range cases {
		body := c.body
		if len(body) > 40 {
			body = body[:40] + "..."
		}
		resp := httpDo(t, url+c.path, c.method, c.body)
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("case %d: %s %s %q -> %d, want %d", i, c.method, c.path, body, resp.StatusCode, c.want)
		}
	}
}

func TestPublishNumberingPerTopic(t *testing.T) {
	_, url := newTestServer(t)
	if n := publish(t, url, "a", "1"); n != 1 {
		t.Fatalf("a1 = %d", n)
	}
	if n := publish(t, url, "a", "2"); n != 2 {
		t.Fatalf("a2 = %d", n)
	}
	if n := publish(t, url, "b", "x"); n != 1 {
		t.Fatalf("b1 = %d", n)
	}
	if n := publish(t, url, "a", "3"); n != 3 {
		t.Fatalf("a3 = %d", n)
	}
}

func TestStatsInitial(t *testing.T) {
	_, url := newTestServer(t)
	c, d := statsOf(t, url)
	if c != 0 || d != 0 {
		t.Fatalf("initial stats = %d,%d", c, d)
	}
}

func TestHelloUniquePerProcess(t *testing.T) {
	h1 := newHub()
	h2 := newHub()
	if h1.e == "" || h1.e == h2.e {
		t.Fatalf("hello strings not distinct: %q %q", h1.e, h2.e)
	}
}
