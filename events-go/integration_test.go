package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// These tests need a real PostgreSQL at $DATABASE_URL. They are skipped when
// it is not set (the build service has no database).

type testEnv struct {
	t     *testing.T
	ts    *httptest.Server
	pool  *pgxpool.Pool
	admin string
	cam   string // unique camera prefix for this run
	sfx   string // unique user suffix for this run
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("no DATABASE_URL")
	}
	pool, err := newPool(url)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	admin := getenv("ADMIN", "admin")
	s := &server{pool: pool, admin: admin}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for i := 0; ; i++ {
		if err := s.migrate(ctx); err == nil {
			break
		}
		if i > 40 {
			t.Fatal("database never came up")
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err := s.ensureAdmin(ctx); err != nil {
		t.Fatalf("ensureAdmin: %v", err)
	}
	raw := make([]byte, 6)
	rand.Read(raw)
	sfx := hex.EncodeToString(raw)
	env := &testEnv{t: t, ts: httptest.NewServer(s.router()), pool: pool, admin: admin, cam: "tc" + sfx, sfx: sfx}
	t.Cleanup(func() {
		env.ts.Close()
		cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer ccancel()
		if _, err := pool.Exec(cctx, `DELETE FROM events WHERE camera LIKE 'tc`+sfx+`%'`); err != nil {
			t.Logf("cleanup events: %v", err)
		}
		if _, err := pool.Exec(cctx, `DELETE FROM users WHERE id LIKE 't%`+sfx+`'`); err != nil {
			t.Logf("cleanup users: %v", err)
		}
		pool.Close()
	})
	// a freshly created database holds no users, so $ADMIN must be admin now
	if r := env.do("GET", "/me", admin, ""); r.code == 401 {
		t.Skip("no admin available on this shared database")
	}
	return env
}

type reply struct {
	code int
	body map[string]any
	raw  []byte
}

func (e *testEnv) do(method, path, user, body string, headers ...[2]string) reply {
	e.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = bytes.NewReader([]byte(body))
	}
	req, err := http.NewRequest(method, e.ts.URL+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	if user != "" {
		req.Header.Set("X-User", user)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i][0], headers[i][1])
	}
	resp, err := e.ts.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	r := reply{code: resp.StatusCode, raw: raw}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &r.body)
	}
	return r
}

func (e *testEnv) want(status int, r reply, what string) {
	e.t.Helper()
	if r.code != status {
		e.t.Fatalf("%s: got %d %s, want %d", what, r.code, r.raw, status)
	}
}

func (e *testEnv) mkUser(name, role string) {
	e.t.Helper()
	e.want(200, e.do("PUT", "/users/"+name, e.admin, `{"role":"`+role+`"}`), "put user "+name)
}

func (e *testEnv) countAdmins() int {
	var n int
	err := e.pool.QueryRow(context.Background(), `SELECT count(*) FROM users WHERE role='admin'`).Scan(&n)
	if err != nil {
		e.t.Fatalf("count admins: %v", err)
	}
	return n
}

func TestIntegration(t *testing.T) {
	env := newTestEnv(t)
	mem1, mem2, dev1 := "t1"+env.sfx, "t2"+env.sfx, "td"+env.sfx
	cam, cam2 := env.cam+"-a", env.cam+"-b"

	// unknown user is 401
	env.want(401, env.do("GET", "/me", "zz-no-such-user", ""), "unknown user")
	// admin can see itself
	r := env.do("GET", "/me", env.admin, "")
	env.want(200, r, "admin /me")
	if r.body["role"] != "admin" {
		t.Fatalf("admin role %v", r.body["role"])
	}

	// members and a device
	env.mkUser(mem1, "member")
	env.mkUser(mem2, "member")
	env.mkUser(dev1, "device")

	// non-admins cannot manage users or grants
	env.want(403, env.do("PUT", "/users/hack", mem1, `{"role":"admin"}`), "member PUT /users")
	env.want(403, env.do("PUT", "/grants", mem1, `{"user":"`+mem1+`","camera":"`+cam+`","level":"view"}`), "member PUT /grants")
	// a device may not get manage
	env.want(422, env.do("PUT", "/grants", env.admin, `{"user":"`+dev1+`","camera":"`+cam+`","level":"manage"}`), "device manage")
	// grant to an unknown user is 404
	env.want(404, env.do("PUT", "/grants", env.admin, `{"user":"zz-no-such-user","camera":"`+cam+`","level":"view"}`), "grant unknown")
	// view, then replaced by manage
	env.want(200, env.do("PUT", "/grants", env.admin, `{"user":"`+mem1+`","camera":"`+cam+`","level":"view"}`), "grant view")
	env.want(403, env.do("POST", "/events", mem1, `{"camera":"`+cam+`","at":1,"kind":"person","labels":[]}`), "view cannot POST")
	env.want(200, env.do("PUT", "/grants", env.admin, `{"user":"`+mem1+`","camera":"`+cam+`","level":"manage"}`), "replace grant")
	r = env.do("GET", "/me", mem1, "")
	env.want(200, r, "me grants")
	if gs, _ := r.body["grants"].([]any); len(gs) != 1 {
		t.Fatalf("grants %v", r.body["grants"])
	}

	// create event
	body := `{"camera":"` + cam + `","at":1700000000000,"kind":"person","labels":["one","two"]}`
	r = env.do("POST", "/events", mem1, body)
	env.want(201, r, "POST event")
	id, _ := r.body["id"].(string)
	if id == "" || r.body["version"].(float64) != 1 || r.body["note"].(string) != "" {
		t.Fatalf("event %s", r.raw)
	}
	if labels, _ := r.body["labels"].([]any); len(labels) != 2 || labels[0] != "one" {
		t.Fatalf("labels %v", r.body["labels"])
	}
	// member without a grant cannot even learn it exists
	env.want(404, env.do("GET", "/events/"+id, mem2, ""), "no-view GET")
	env.want(200, env.do("GET", "/events/"+id, mem1, ""), "GET event")
	env.want(400, env.do("POST", "/events", mem1, `{"camera":"`+cam+`","at":1}`), "missing fields")
	env.want(400, env.do("POST", "/events", mem1, `not json`), "not json")

	// PATCH
	env.want(428, env.do("PATCH", "/events/"+id, mem1, `{"note":"hi"}`), "patch no If-Match")
	env.want(412, env.do("PATCH", "/events/"+id, mem1, `{"note":"hi"}`, [2]string{"If-Match", "9"}), "patch stale")
	env.want(400, env.do("PATCH", "/events/"+id, mem1, `{"note":"hi"}`, [2]string{"If-Match", "x"}), "patch bad version")
	r = env.do("PATCH", "/events/"+id, mem1, `{"note":"hi"}`, [2]string{"If-Match", "1"})
	env.want(200, r, "patch ok")
	if r.body["version"].(float64) != 2 || r.body["note"].(string) != "hi" {
		t.Fatalf("patched %s", r.raw)
	}
	// device without grants cannot patch
	env.want(403, env.do("PATCH", "/events/"+id, dev1, `{"note":"x"}`, [2]string{"If-Match", "2"}), "device patch")

	// idempotency: replay, different body, and true concurrency
	key := "k" + env.sfx
	r1 := env.do("POST", "/events", mem1, body, [2]string{"Idempotency-Key", key})
	env.want(201, r1, "idem first")
	if r1.body["id"] != id {
		t.Fatalf("idempotent replay stored a new event: %v vs %v", r1.body["id"], id)
	}
	r2 := env.do("POST", "/events", mem1, `{"camera":"`+cam+`","at":2,"kind":"person","labels":[]}`, [2]string{"Idempotency-Key", key})
	env.want(409, r2, "idem other body")
	var wg sync.WaitGroup
	codes := make([]any, 8)
	ids := make([]any, 8)
	for i := range ids {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rr := env.do("POST", "/events", mem1, body, [2]string{"Idempotency-Key", "cc" + env.sfx})
			codes[i] = rr.code
			ids[i] = rr.body["id"]
		}(i)
	}
	wg.Wait()
	for i := range ids {
		if codes[i] != 201 || ids[i] != ids[0] || ids[0] == nil {
			t.Fatalf("concurrent idempotent POSTs disagreed: %v %v", codes, ids)
		}
	}

	// paging: three events, newest first; paging is stable under deletes
	for _, at := range []int{10, 20, 30} {
		env.want(201, env.do("POST", "/events", mem1, fmt.Sprintf(`{"camera":"`+cam2+`","at":%d,"kind":"motion","labels":[]}`, at)), "seed")
	}
	r = env.do("GET", "/events?camera="+cam2+"&limit=2", mem1, "")
	env.want(200, r, "list page1")
	evs, _ := r.body["events"].([]any)
	if len(evs) != 2 || evs[0].(map[string]any)["at"].(float64) != 30 {
		t.Fatalf("page1 %s", r.raw)
	}
	next, _ := r.body["next"].(string)
	if next == "" {
		t.Fatal("page1 has no next")
	}
	// delete the middle event meanwhile: page 2 must neither repeat nor skip
	middle := evs[1].(map[string]any)["id"].(string)
	env.want(200, env.do("DELETE", "/events/"+middle, mem1, ""), "delete middle")
	r = env.do("GET", "/events?camera="+cam2+"&limit=2&after="+next, mem1, "")
	env.want(200, r, "list page2")
	if evs, _ = r.body["events"].([]any); len(evs) != 1 || evs[0].(map[string]any)["at"].(float64) != 10 {
		t.Fatalf("page2 %s", r.raw)
	}
	if r.body["next"] != nil {
		t.Fatal("page2 next must be null")
	}
	// bad parameters
	env.want(400, env.do("GET", "/events?after=zzz!", mem1, ""), "bad after")
	env.want(400, env.do("GET", "/events?limit=0", mem1, ""), "limit 0")
	env.want(400, env.do("GET", "/events?from=x", mem1, ""), "bad from")
	env.want(400, env.do("GET", "/events?kind=bogus", mem1, ""), "bad kind")
	// caller without any grant: empty list, not an error
	env.want(200, env.do("GET", "/events?camera="+cam2, mem2, ""), "empty list")

	// '*' grants cover cameras that do not exist yet
	env.want(200, env.do("PUT", "/grants", env.admin, `{"user":"`+mem2+`","camera":"*","level":"manage"}`), "star grant")
	env.want(201, env.do("POST", "/events", mem2, `{"camera":"`+env.cam+`-future","at":5,"kind":"animal","labels":[]}`), "star POST")
	// deleting the grant takes effect for the next request
	env.want(200, env.do("DELETE", "/grants", env.admin, `{"user":"`+mem2+`","camera":"*"}`), "delete grant")
	env.want(403, env.do("POST", "/events", mem2, `{"camera":"`+env.cam+`-future","at":5,"kind":"animal","labels":[]}`), "after grant delete")
	env.want(404, env.do("DELETE", "/grants", env.admin, `{"user":"`+mem2+`","camera":"*"}`), "delete grant again")

	// a device may get view but never manage, on one camera or on '*'
	env.want(422, env.do("PUT", "/grants", env.admin, `{"user": "`+dev1+`", "camera": "`+cam+`", "level": "manage"}`), "device manage one")
	env.want(422, env.do("PUT", "/grants", env.admin, `{"user": "`+dev1+`", "camera": "*", "level": "manage"}`), "device manage star")
	env.want(200, env.do("PUT", "/grants", env.admin, `{"user": "`+dev1+`", "camera": "`+cam+`", "level": "view"}`), "device view")
	// device with view: GET an event is 200, POST is 403
	env.want(200, env.do("GET", "/events/"+id, dev1, ""), "device GET view")
	env.want(403, env.do("POST", "/events", dev1, `{"camera": "`+cam+`", "at": 7, "kind": "person", "labels": []}`), "device POST denied")

	// a member with a manage grant cannot become a device
	env.want(409, env.do("PUT", "/users/"+mem1, env.admin, `{"role": "device"}`), "manage to device")
	// ... and the failed change left them a member who can still POST
	r = env.do("GET", "/me", mem1, "")
	env.want(200, r, "me after 409")
	if r.body["role"] != "member" {
		t.Fatalf("demoted to %v after 409", r.body["role"])
	}
	env.want(201, env.do("POST", "/events", mem1, `{"camera": "`+cam+`", "at": 8, "kind": "vehicle", "labels": []}`), "member still manage")
	// deleting a user deletes it and its grants with it
	env.want(200, env.do("DELETE", "/users/"+mem2, env.admin, ""), "delete user")
	env.want(401, env.do("GET", "/me", mem2, ""), "deleted user /me")

	// the last admin cannot be removed or demoted (only checkable when this
	// run really left exactly one admin in the database)
	if env.countAdmins() == 1 {
		env.want(409, env.do("DELETE", "/users/"+env.admin, env.admin, ""), "delete last admin")
		env.want(409, env.do("PUT", "/users/"+env.admin, env.admin, `{"role":"member"}`), "demote last admin")
	}

	for _, u := range []string{mem1, dev1} {
		env.do("DELETE", "/users/"+u, env.admin, "")
	}
}
