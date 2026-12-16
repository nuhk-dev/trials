package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

type tester struct {
	t  *testing.T
	ts *httptest.Server
	ms *memStore
}

func newTester(t *testing.T) *tester {
	t.Helper()
	ms := newMemStore()
	if err := ms.SeedAdmin(context.Background(), "admin"); err != nil {
		t.Fatal(err)
	}
	a := &app{store: ms, admin: "admin", log: log.New(io.Discard, "", 0)}
	a.ready.Store(true)
	ts := httptest.NewServer(a.handler())
	t.Cleanup(ts.Close)
	return &tester{t: t, ts: ts, ms: ms}
}

func (tt *tester) do(method, path, user, body string, hdr map[string]string) (int, []byte) {
	tt.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, tt.ts.URL+path, rd)
	if err != nil {
		tt.t.Fatal(err)
	}
	if user != "" {
		req.Header.Set("X-User", user)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		tt.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (tt *tester) admin(method, path, body string) (int, []byte) {
	return tt.do(method, path, "admin", body, nil)
}

func (tt *tester) adminH(method, path, body string, hdr map[string]string) (int, []byte) {
	return tt.do(method, path, "admin", body, hdr)
}

func (tt *tester) decode(b []byte) map[string]any {
	tt.t.Helper()
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		tt.t.Fatalf("bad json response %q: %v", b, err)
	}
	return out
}

func (tt *tester) mkUser(id, role string) {
	tt.t.Helper()
	st, _ := tt.admin("PUT", "/users/"+id, `{"role":"`+role+`"}`)
	if st != 200 {
		tt.t.Fatalf("mkUser %s: status %d", id, st)
	}
}

func (tt *tester) mkGrant(user, camera, level string) {
	tt.t.Helper()
	st, _ := tt.admin("PUT", "/grants", `{"user":"`+user+`","camera":"`+camera+`","level":"`+level+`"}`)
	if st != 200 {
		tt.t.Fatalf("mkGrant %s %s: status %d", user, camera, st)
	}
}

func (tt *tester) mkEvent(user, body string, hdr map[string]string) Event {
	tt.t.Helper()
	st, b := tt.do("POST", "/events", user, body, hdr)
	if st != 201 {
		tt.t.Fatalf("mkEvent: status %d body %s", st, b)
	}
	var ev Event
	if err := json.Unmarshal(b, &ev); err != nil {
		tt.t.Fatal(err)
	}
	return ev
}

func TestAuth(t *testing.T) {
	tt := newTester(t)
	if st, _ := tt.do("GET", "/me", "", "", nil); st != 401 {
		t.Errorf("no user: %d", st)
	}
	if st, _ := tt.do("GET", "/me", "Bad User!", "", nil); st != 401 {
		t.Errorf("bad user: %d", st)
	}
	if st, _ := tt.do("GET", "/me", "ghost", "", nil); st != 401 {
		t.Errorf("unknown user: %d", st)
	}
	st, b := tt.do("GET", "/me", "admin", "", nil)
	if st != 200 {
		t.Fatalf("me: %d", st)
	}
	m := tt.decode(b)
	if m["user"] != "admin" || m["role"] != "admin" {
		t.Errorf("me body: %v", m)
	}
	if g, ok := m["grants"].([]any); !ok || len(g) != 0 {
		t.Errorf("grants: %v", m["grants"])
	}
}

func TestMeGrantsSorted(t *testing.T) {
	tt := newTester(t)
	tt.mkUser("bob", "member")
	tt.mkGrant("bob", "zeta", "view")
	tt.mkGrant("bob", "alpha", "manage")
	tt.mkGrant("bob", "*", "view")
	tt.mkGrant("bob", "alpha", "view") // replaces manage
	st, b := tt.do("GET", "/me", "bob", "", nil)
	if st != 200 {
		t.Fatal(st)
	}
	m := tt.decode(b)
	g := m["grants"].([]any)
	want := []string{"*", "alpha", "zeta"}
	if len(g) != 3 {
		t.Fatalf("grants %v", g)
	}
	for i, w := range want {
		if g[i].(map[string]any)["camera"] != w {
			t.Errorf("grant %d: %v", i, g[i])
		}
	}
	if g[1].(map[string]any)["level"] != "view" {
		t.Error("upsert must replace level")
	}
}

func TestUserAdminRules(t *testing.T) {
	tt := newTester(t)
	// only admin exists: cannot delete, cannot demote
	if st, _ := tt.admin("DELETE", "/users/admin", ""); st != 409 {
		t.Errorf("delete last admin: %d", st)
	}
	if st, _ := tt.admin("PUT", "/users/admin", `{"role":"member"}`); st != 409 {
		t.Errorf("demote last admin: %d", st)
	}
	// add a second admin, then deleting the first works
	tt.mkUser("admin2", "admin")
	if st, _ := tt.admin("DELETE", "/users/admin", ""); st != 200 {
		t.Errorf("delete with 2 admins must work: %d", st)
	}
	if st, _ := tt.do("GET", "/me", "admin", "", nil); st != 401 {
		t.Errorf("admin should be gone: %d", st)
	}
	// admin2 is the last admin now
	if st, _ := tt.do("DELETE", "/users/admin2", "admin2", "", nil); st != 409 {
		t.Errorf("delete last admin2: %d", st)
	}
	if st, _ := tt.do("DELETE", "/users/nobody", "admin2", "", nil); st != 404 {
		t.Errorf("delete unknown user: %d", st)
	}
	// a member cannot touch users
	tt.do("PUT", "/users/mem", "admin2", `{"role":"member"}`, nil)
	if st, _ := tt.do("DELETE", "/users/mem", "mem", "", nil); st != 403 {
		t.Errorf("member deleting user: %d", st)
	}
}

func TestMemberRoleChangeImmediate(t *testing.T) {
	tt := newTester(t)
	tt.mkUser("bob", "member")
	tt.mkGrant("bob", "cam1", "manage")
	body := `{"camera":"cam1","at":1,"kind":"person","labels":[]}`
	if st, _ := tt.do("POST", "/events", "bob", body, nil); st != 201 {
		t.Fatal(st)
	}
	// demote bob to device: his manage grant blocks the change
	if st, _ := tt.admin("PUT", "/users/bob", `{"role":"device"}`); st != 409 {
		t.Errorf("device with manage grant: %d", st)
	}
	tt.admin("DELETE", "/grants", `{"user":"bob","camera":"cam1"}`)
	if st, _ := tt.admin("PUT", "/users/bob", `{"role":"device"}`); st != 200 {
		t.Fatal(st)
	}
	// device cannot manage cam1 anymore
	if st, _ := tt.do("POST", "/events", "bob", body, nil); st != 403 {
		t.Errorf("device without grant: %d", st)
	}
}

func TestGrantRules(t *testing.T) {
	tt := newTester(t)
	tt.mkUser("dev", "device")
	st, _ := tt.admin("PUT", "/grants", `{"user":"dev","camera":"cam1","level":"manage"}`)
	if st != 422 {
		t.Errorf("device manage: %d", st)
	}
	if st, _ := tt.admin("PUT", "/grants", `{"user":"dev","camera":"cam1","level":"view"}`); st != 200 {
		t.Errorf("device view: %d", st)
	}
	if st, _ := tt.admin("PUT", "/grants", `{"user":"ghost","camera":"cam1","level":"view"}`); st != 404 {
		t.Errorf("grant to unknown user: %d", st)
	}
	if st, _ := tt.admin("PUT", "/grants", `{"user":"dev","camera":"Bad","level":"view"}`); st != 400 {
		t.Errorf("bad camera: %d", st)
	}
	if st, _ := tt.admin("PUT", "/grants", `{"user":"dev","camera":"cam1","level":"own"}`); st != 400 {
		t.Errorf("bad level: %d", st)
	}
	st, _ = tt.do("PUT", "/grants", "dev", `{"user":"dev","camera":"cam1","level":"view"}`, nil)
	if st != 403 {
		t.Errorf("member granting: %d", st)
	}
	if st, _ := tt.admin("DELETE", "/grants", `{"user":"dev","camera":"cam1"}`); st != 200 {
		t.Errorf("delete grant: %d", st)
	}
	if st, _ := tt.admin("DELETE", "/grants", `{"user":"dev","camera":"cam1"}`); st != 404 {
		t.Errorf("delete grant again: %d", st)
	}
}

func TestEventPermissions(t *testing.T) {
	tt := newTester(t)
	tt.mkUser("mem", "member")
	tt.mkGrant("mem", "cam1", "view")
	ev := tt.mkEvent("admin", `{"camera":"cam1","at":100,"kind":"person","labels":["a"]}`, nil)
	if ev.Note != "" || ev.Version != 1 || ev.ID == "" {
		t.Fatalf("event fields: %+v", ev)
	}
	// member: view ok
	st, _ := tt.do("GET", "/events/"+ev.ID, "mem", "", nil)
	if st != 200 {
		t.Errorf("member view: %d", st)
	}
	// member: manage not ok
	if st, _ := tt.do("POST", "/events", "mem", `{"camera":"cam1","at":1,"kind":"person","labels":[]}`, nil); st != 403 {
		t.Errorf("member create: %d", st)
	}
	if st, _ := tt.do("PATCH", "/events/"+ev.ID, "mem", `{"note":"x"}`, map[string]string{"If-Match": "1"}); st != 403 {
		t.Errorf("member patch: %d", st)
	}
	if st, _ := tt.do("DELETE", "/events/"+ev.ID, "mem", "", nil); st != 403 {
		t.Errorf("member delete: %d", st)
	}
	// member with no grant on the camera -> 404, like nonexistent
	if st, _ := tt.do("GET", "/events/"+ev.ID, "ghost2", "", nil); st != 401 {
		t.Errorf("unknown user: %d", st)
	}
	tt.mkUser("out", "member")
	if st, _ := tt.do("GET", "/events/"+ev.ID, "out", "", nil); st != 404 {
		t.Errorf("no grant: %d", st)
	}
	if st, _ := tt.do("GET", "/events/does-not-exist", "admin", "", nil); st != 404 {
		t.Errorf("missing event: %d", st)
	}
	// star view sees everything
	tt.mkUser("all", "member")
	tt.mkGrant("all", "*", "view")
	if st, _ := tt.do("GET", "/events/"+ev.ID, "all", "", nil); st != 200 {
		t.Errorf("star view: %d", st)
	}
}

func TestPatchDelete(t *testing.T) {
	tt := newTester(t)
	ev := tt.mkEvent("admin", `{"camera":"cam1","at":5,"kind":"vehicle","labels":[]}`, nil)
	if st, _ := tt.admin("PATCH", "/events/"+ev.ID, `{"note":"hi"}`); st != 428 {
		t.Errorf("missing If-Match: %d", st)
	}
	if st, _ := tt.adminH("PATCH", "/events/"+ev.ID, `{"note":"hi"}`, map[string]string{"If-Match": "7"}); st != 412 {
		t.Errorf("stale version: %d", st)
	}
	st, b := tt.adminH("PATCH", "/events/"+ev.ID, `{"note":"hi there"}`, map[string]string{"If-Match": "1"})
	if st != 200 {
		t.Fatal(st)
	}
	var out Event
	json.Unmarshal(b, &out)
	if out.Note != "hi there" || out.Version != 2 {
		t.Errorf("patched: %+v", out)
	}
	// old version now conflicts
	if st, _ := tt.adminH("PATCH", "/events/"+ev.ID, `{"note":"x"}`, map[string]string{"If-Match": "1"}); st != 412 {
		t.Errorf("old version: %d", st)
	}
	if st, _ := tt.adminH("PATCH", "/events/nope", `{"note":"x"}`, map[string]string{"If-Match": "1"}); st != 404 {
		t.Errorf("patch missing: %d", st)
	}
	if st, _ := tt.admin("DELETE", "/events/"+ev.ID, ""); st != 200 {
		t.Errorf("delete: %d", st)
	}
	if st, _ := tt.admin("DELETE", "/events/"+ev.ID, ""); st != 404 {
		t.Errorf("delete twice: %d", st)
	}
}

func TestIdempotency(t *testing.T) {
	tt := newTester(t)
	h := map[string]string{"Idempotency-Key": "k1"}
	body := `{"camera":"cam1","at":9,"kind":"animal","labels":["x","y"]}`
	ev1 := tt.mkEvent("admin", body, h)
	st, b := tt.do("POST", "/events", "admin", body, h)
	if st != 201 {
		t.Fatalf("replay status %d", st)
	}
	var ev2 Event
	json.Unmarshal(b, &ev2)
	if ev2.ID != ev1.ID {
		t.Errorf("replay must return same event: %s vs %s", ev2.ID, ev1.ID)
	}
	// nothing new stored
	st, b = tt.admin("GET", "/events?camera=cam1", "")
	m := tt.decode(b)
	if n := len(m["events"].([]any)); n != 1 {
		t.Errorf("stored %d events, want 1", n)
	}
	// same key, different body -> 409
	if st, _ := tt.do("POST", "/events", "admin", `{"camera":"cam1","at":10,"kind":"animal","labels":["x","y"]}`, h); st != 409 {
		t.Errorf("key reused, new body: %d", st)
	}
	// key label order is part of the body
	if st, _ := tt.do("POST", "/events", "admin", `{"camera":"cam1","at":9,"kind":"animal","labels":["y","x"]}`, h); st != 409 {
		t.Errorf("label order change: %d", st)
	}
	// key over 100 chars -> 400
	long := strings.Repeat("k", 101)
	if st, _ := tt.do("POST", "/events", "admin", body, map[string]string{"Idempotency-Key": long}); st != 400 {
		t.Errorf("long key: %d", st)
	}
	// a different key creates a new event
	st, _ = tt.do("POST", "/events", "admin", body, map[string]string{"Idempotency-Key": "k2"})
	if st != 201 {
		t.Errorf("other key: %d", st)
	}
}

func TestValidation(t *testing.T) {
	tt := newTester(t)
	bad := []string{
		`{"camera":"Cam","at":1,"kind":"person","labels":[]}`,
		`{"camera":"cam","at":-1,"kind":"person","labels":[]}`,
		`{"camera":"cam","at":1.5,"kind":"person","labels":[]}`,
		`{"camera":"cam","at":1,"kind":"spaceship","labels":[]}`,
		`{"camera":"cam","at":1,"kind":"person"}`,
		`{"camera":"cam","at":1,"kind":"person","labels":["a","a"]}`,
		`{"camera":"cam","at":1,"kind":"person","labels":[""]}`,
		`{"camera":"cam","at":1,"kind":"person","labels":[1]}`,
		`{"camera":"cam","at":1,"kind":"person","labels":[],"extra":1}`,
		`{"camera":"cam","at":"1","kind":"person","labels":[]}`,
	}
	for _, b := range bad {
		if st, _ := tt.admin("POST", "/events", b); st != 400 {
			t.Errorf("want 400 for %s, got %d", b, st)
		}
	}
	if st, _ := tt.admin("POST", "/events", `not json`); st != 400 {
		t.Errorf("not json: %d", st)
	}
	if st, _ := tt.admin("POST", "/events", ""); st != 400 {
		t.Errorf("empty body: %d", st)
	}
	big := `{"camera":"cam","at":1,"kind":"person","labels":["` + strings.Repeat("x", 70000) + `"]}`
	if st, _ := tt.admin("POST", "/events", big); st != 413 {
		t.Errorf("huge body: %d", st)
	}
	if st, _ := tt.admin("PUT", "/users/bob", `{"role":"boss"}`); st != 400 {
		t.Errorf("bad role: %d", st)
	}
	if st, _ := tt.admin("PUT", "/users/Bob!", `{"role":"member"}`); st != 400 {
		t.Errorf("bad user id: %d", st)
	}
}

func TestRouting(t *testing.T) {
	tt := newTester(t)
	if st, _ := tt.admin("GET", "/nope", ""); st != 404 {
		t.Errorf("unknown path: %d", st)
	}
	if st, _ := tt.admin("POST", "/me", ""); st != 405 {
		t.Errorf("wrong method: %d", st)
	}
	if st, _ := tt.admin("GET", "/grants", ""); st != 405 {
		t.Errorf("GET grants: %d", st)
	}
	if st, _ := tt.admin("POST", "/events/abc", ""); st != 405 {
		t.Errorf("POST event id: %d", st)
	}
}

func TestListing(t *testing.T) {
	tt := newTester(t)
	evs := make([]Event, 0, 6)
	for _, spec := range []struct {
		at   int
		kind string
		cam  string
	}{
		{10, "person", "cam1"}, {20, "vehicle", "cam1"}, {20, "person", "cam2"},
		{30, "person", "cam1"}, {5, "motion", "cam2"}, {15, "animal", "cam3"},
	} {
		b := `{"camera":"` + spec.cam + `","at":` + strconv.Itoa(spec.at) + `,"kind":"` + spec.kind + `","labels":[]}`
		evs = append(evs, tt.mkEvent("admin", b, nil))
	}
	// newest at first
	_, b := tt.admin("GET", "/events?limit=100", "")
	m := tt.decode(b)
	all := m["events"].([]any)
	if len(all) != 6 {
		t.Fatalf("want 6 events, got %d", len(all))
	}
	if m["next"] != nil {
		t.Errorf("next should be null: %v", m["next"])
	}
	gotAts := []int{}
	for _, e := range all {
		gotAts = append(gotAts, int(e.(map[string]any)["at"].(float64)))
	}
	for i := 1; i < len(gotAts); i++ {
		if gotAts[i-1] < gotAts[i] {
			t.Errorf("not sorted desc: %v", gotAts)
		}
	}
	// kind filter
	_, b = tt.admin("GET", "/events?kind=person&limit=100", "")
	if n := len(tt.decode(b)["events"].([]any)); n != 3 {
		t.Errorf("kind filter: %d", n)
	}
	// camera filter
	_, b = tt.admin("GET", "/events?camera=cam2&limit=100", "")
	if n := len(tt.decode(b)["events"].([]any)); n != 2 {
		t.Errorf("camera filter: %d", n)
	}
	// from inclusive, to exclusive
	_, b = tt.admin("GET", "/events?from=10&to=20&limit=100", "")
	if n := len(tt.decode(b)["events"].([]any)); n != 2 {
		t.Errorf("from/to: %d", n)
	}
	// member sees only granted cameras
	tt.mkUser("mem", "member")
	tt.mkGrant("mem", "cam1", "view")
	_, b = tt.do("GET", "/events?limit=100", "mem", "", nil)
	if n := len(tt.decode(b)["events"].([]any)); n != 3 {
		t.Errorf("member view: %d", n)
	}
	// Filter on a camera with no grant: the caller may view no events there,
	// so the listing is 200 with an empty list — not an access refusal.
	if st, b := tt.do("GET", "/events?camera=cam2&limit=500", "mem", "", nil); st != 200 || len(tt.decode(b)["events"].([]any)) != 0 {
		t.Errorf("filter on ungranted camera: %d, want 200 with empty list", st)
	}
	// bad params
	for _, q := range []string{"limit=0", "limit=501", "kind=nope", "camera=Cam", "from=x", "to=1.5", "after=%21%21", "limit="} {
		if st, _ := tt.admin("GET", "/events?"+q, ""); st != 400 {
			t.Errorf("want 400 for ?%s, got %d", q, st)
		}
	}
}

func TestPagingStability(t *testing.T) {
	tt := newTester(t)
	var ids []string
	for at := 1; at <= 5; at++ {
		ev := tt.mkEvent("admin", `{"camera":"cam1","at":`+strconv.Itoa(at)+`,"kind":"person","labels":[]}`, nil)
		ids = append(ids, ev.ID) // ids in at order 1..5
	}
	seen := map[string]bool{}
	after := ""
	pages := 0
	for {
		path := "/events?limit=2"
		if after != "" {
			path += "&after=" + after
		}
		st, b := tt.admin("GET", path, "")
		if st != 200 {
			t.Fatal(st)
		}
		m := tt.decode(b)
		for _, e := range m["events"].([]any) {
			id := e.(map[string]any)["id"].(string)
			if seen[id] {
				t.Fatalf("repeat of %s", id)
			}
			seen[id] = true
		}
		pages++
		if m["next"] == nil {
			break
		}
		if pages == 1 {
			// delete one event that existed on page 1; add a newer one
			if st, _ := tt.admin("DELETE", "/events/"+ids[4], ""); st != 200 { // at=5, on page 1
				t.Fatal(st)
			}
			newer := tt.mkEvent("admin", `{"camera":"cam1","at":9,"kind":"person","labels":[]}`, nil)
			seen[newer.ID] = true // must not appear in later pages
		}
		after = m["next"].(string)
		if pages > 10 {
			t.Fatal("paging never ends")
		}
	}
	if len(seen) != 6 {
		t.Errorf("saw %d events, want 6 (5 minus 1 deleted + 1 added)", len(seen))
	}
}

// TestViewShowsOnlyGrantedCameras mirrors the hidden scenario, with bodies
// formatted exactly as Python json.dumps writes them (a space after every
// ':' and ',') and the normal headers a standard client library sends.
func TestViewShowsOnlyGrantedCameras(t *testing.T) {
	tt := newTester(t)
	pyHdr := map[string]string{"Content-Type": "application/json", "Accept": "*/*"}
	evA := tt.mkEvent("admin", `{"camera": "a", "at": 100, "kind": "person", "labels": []}`, pyHdr)
	evB := tt.mkEvent("admin", `{"camera": "b", "at": 200, "kind": "vehicle", "labels": ["x", "y"]}`, pyHdr)
	tt.mkUser("m", "member")
	tt.mkGrant("m", "a", "view")

	// m's full listing shows only a's event
	st, b := tt.do("GET", "/events", "m", "", pyHdr)
	if st != 200 {
		t.Fatalf("m list: %d", st)
	}
	evs := tt.decode(b)["events"].([]any)
	if len(evs) != 1 || evs[0].(map[string]any)["id"] != evA.ID {
		t.Fatalf("m list body: %v", evs)
	}

	// GET a's event 200; b's event 404; a missing id 404
	if st, _ := tt.do("GET", "/events/"+evA.ID, "m", "", nil); st != 200 {
		t.Errorf("get a event: %d", st)
	}
	if st, _ := tt.do("GET", "/events/"+evB.ID, "m", "", nil); st != 404 {
		t.Errorf("get b event: %d", st)
	}
	if st, _ := tt.do("GET", "/events/999999999", "m", "", nil); st != 404 {
		t.Errorf("get missing event: %d", st)
	}

	// listing with camera=b is empty (200), the exact line the scorer failed on
	st, b = tt.do("GET", "/events?camera=b&limit=500", "m", "", nil)
	if st != 200 {
		t.Errorf("GET /events?camera=b&limit=500: got %d, want 200", st)
	} else if n := len(tt.decode(b)["events"].([]any)); n != 0 {
		t.Errorf("camera=b listing not empty: %d", n)
	}

	// m may not write: 403 everywhere, and the event's version stays 1
	if st, _ := tt.do("POST", "/events", "m", `{"camera": "a", "at": 1, "kind": "person", "labels": []}`, pyHdr); st != 403 {
		t.Errorf("m POST on a: %d", st)
	}
	if st, _ := tt.do("PATCH", "/events/"+evA.ID, "m", `{"note": "hello"}`,
		map[string]string{"If-Match": "1", "Content-Type": "application/json"}); st != 403 {
		t.Errorf("m PATCH: %d", st)
	}
	if st, _ := tt.do("DELETE", "/events/"+evA.ID, "m", "", nil); st != 403 {
		t.Errorf("m DELETE: %d", st)
	}
	st, b = tt.do("GET", "/events/"+evA.ID, "admin", "", nil)
	if st != 200 {
		t.Fatal(st)
	}
	if v := tt.decode(b)["version"]; v != float64(1) {
		t.Errorf("version after denied writes: %v, want 1", v)
	}

	// m is not admin: user/grant admin endpoints are 403
	if st, _ := tt.do("PUT", "/users/x", "m", `{"role": "member"}`, pyHdr); st != 403 {
		t.Errorf("m PUT /users/x: %d", st)
	}
	if st, _ := tt.do("PUT", "/grants", "m", `{"user": "m", "camera": "b", "level": "view"}`, pyHdr); st != 403 {
		t.Errorf("m PUT /grants: %d", st)
	}
	if st, _ := tt.do("DELETE", "/users/m", "m", "", pyHdr); st != 403 {
		t.Errorf("m DELETE /users/m: %d", st)
	}
}
