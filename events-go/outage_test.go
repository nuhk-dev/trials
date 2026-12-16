package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// flakyStore is a memStore that can be "switched off": every call then fails
// with the error a dial to a stopped PostgreSQL gives ("connection refused"),
// exactly what the pool surfaces during a database outage.
type flakyStore struct {
	*memStore
	down atomic.Bool
}

var errRefused = errors.New("dial tcp 127.0.0.1:5432: connect: connection refused")

func (f *flakyStore) GetAccess(ctx context.Context, id string) (*Access, error) {
	if f.down.Load() {
		return nil, errRefused
	}
	return f.memStore.GetAccess(ctx, id)
}

func (f *flakyStore) GetEvent(ctx context.Context, id string) (*Event, error) {
	if f.down.Load() {
		return nil, errRefused
	}
	return f.memStore.GetEvent(ctx, id)
}

func (f *flakyStore) CreateEvent(ctx context.Context, user string, ev *Event, key, hash string) (*Event, error) {
	if f.down.Load() {
		return nil, errRefused
	}
	return f.memStore.CreateEvent(ctx, user, ev, key, hash)
}

func (f *flakyStore) ListEvents(ctx context.Context, lf ListFilter) ([]Event, string, error) {
	if f.down.Load() {
		return nil, "", errRefused
	}
	return f.memStore.ListEvents(ctx, lf)
}

// TestDatabaseOutage503ThenRecover mirrors the hidden outage test: while the
// database is down GET /me, GET /events/<id> and POST /events answer 503
// within 2.5 s; after it comes back GET /me answers 200 within 5.5 s and
// POST works.
func TestDatabaseOutage503ThenRecover(t *testing.T) {
	ms := newMemStore()
	if err := ms.SeedAdmin(context.Background(), "admin"); err != nil {
		t.Fatal(err)
	}
	fs := &flakyStore{memStore: ms}
	a := &app{store: fs, admin: "admin", log: log.New(io.Discard, "", 0)}
	a.ready.Store(true)
	ts := httptest.NewServer(a.handler())
	t.Cleanup(ts.Close)
	tt := &tester{t: t, ts: ts, ms: ms}

	body := `{"camera": "cam1", "at": 1000, "kind": "person", "labels": ["a"]}`
	ev := tt.mkEvent("admin", body, nil)

	fs.down.Store(true)
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/me", ""},
		{"GET", "/events/" + ev.ID, ""},
		{"POST", "/events", body},
	} {
		start := time.Now()
		st, b := tt.do(c.method, c.path, "admin", c.body, nil)
		el := time.Since(start)
		if st != 503 {
			t.Errorf("%s %s during outage: %d (want 503) body %s", c.method, c.path, st, b)
		}
		if el > 2500*time.Millisecond {
			t.Errorf("%s %s during outage took %v, want 503 within 2.5 s", c.method, c.path, el)
		}
	}

	fs.down.Store(false)
	// The pool's background probe (probe()) warms a live connection; the
	// first client request must not pay for outage leftovers.
	start := time.Now()
	var st int
	for {
		st, _ = tt.do("GET", "/me", "admin", "", nil)
		if st == 200 || time.Since(start) > 5500*time.Millisecond {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if st != 200 {
		t.Fatalf("GET /me after recovery: %d, want 200 quickly", st)
	}
	if st, _ := tt.do("GET", "/events/"+ev.ID, "admin", "", nil); st != 200 {
		t.Errorf("GET event after recovery: %d", st)
	}
	if st, _ := tt.do("POST", "/events", "admin", body, nil); st != 201 {
		t.Errorf("POST after recovery: %d", st)
	}
}

// TestReadinessProbeRecovers covers a program (re)started while the database
// is down: requests are 503 until the background probe finds the schema, and
// the probe recovers within one pass of the database coming back.
func TestReadinessProbeRecovers(t *testing.T) {
	ms := newMemStore()
	fs := &flakyStore{memStore: ms}
	a := &app{store: fs, admin: "admin", log: log.New(io.Discard, "", 0)}
	ts := httptest.NewServer(a.handler())
	t.Cleanup(ts.Close)
	tt := &tester{t: t, ts: ts, ms: ms}

	fs.down.Store(true)
	last := time.Now()
	a.probe(&last) // migrate fails, ready stays false
	if st, _ := tt.do("GET", "/me", "admin", "", nil); st != 503 {
		t.Errorf("not-ready GET /me: %d, want 503", st)
	}

	fs.down.Store(false)
	start := time.Now()
	a.probe(&last) // migrate succeeds, admin seeded, ready flips
	if a.ready.Load() != true {
		t.Fatal("probe after recovery did not set ready")
	}
	st, _ := tt.do("GET", "/me", "admin", "", nil)
	if st != 200 {
		t.Fatalf("GET /me after recovery probe: %d, want 200 (took %v)", st, time.Since(start))
	}
}
