package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// withShortTimings shortens the store timing knobs for one test.
func withShortTimings(t *testing.T) {
	t.Helper()
	ri, rt, st, kw := refreshInterval, retryInterval, stalenessLimit, kidMissWindow
	t.Cleanup(func() {
		refreshInterval, retryInterval, stalenessLimit, kidMissWindow = ri, rt, st, kw
	})
	refreshInterval = 20 * time.Millisecond
	retryInterval = 10 * time.Millisecond
	stalenessLimit = 300 * time.Millisecond
	kidMissWindow = 30 * time.Millisecond
}

func testCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return ctx
}

func waitFor(t *testing.T, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timeout waiting for: " + msg)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestFetchFailuresKeepLastGood(t *testing.T) {
	f := newFixture(t)
	if got := f.checkValid(f.ecKey); got != http.StatusOK {
		t.Fatalf("baseline: got %d, want 200", got)
	}
	cases := []struct{ name string; status int; data []byte }{
		{"500", http.StatusInternalServerError, nil},
		{"non-JSON", http.StatusOK, []byte(`not json`)},
		{"no keys array", http.StatusOK, []byte(`{"nokeys":[]}`)},
		{"keys not array", http.StatusOK, []byte(`{"keys":"x"}`)},
		{"oversized", http.StatusOK, []byte(`{"keys":[]}` + strings.Repeat("x", maxJWKSSet))},
	}
	for _, c := range cases {
		f.ks.publishRaw(c.status, c.data)
		if f.store.fetch() {
			t.Fatalf("fetch with %s reported success", c.name)
		}
	}
	// The last good set is still in use.
	if got := f.checkValid(f.ecKey); got != http.StatusOK {
		t.Fatalf("after failures: got %d, want 200", got)
	}
	// Non-object entries are skipped individually, not the whole set; the
	// resulting (here empty) set is the new good set.
	f.ks.publishRaw(http.StatusOK, []byte(`{"keys":["junk",null,17,[1],{"kty":"bogus"}]}`))
	if !f.store.fetch() {
		t.Fatal("fetch with skippable entries reported failure")
	}
	if f.store.stale() {
		t.Fatal("store stale after a good fetch of a set with only skippable entries")
	}
	if got := f.checkValid(f.ecKey); got != http.StatusUnauthorized {
		t.Fatalf("after skipping all entries: got %d, want 401", got)
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	ks := &keyServer{status: http.StatusOK}
	ks.publish(newKeyFixture(t, "ES256", "kid-es"))
	keys := httptest.NewServer(ks)
	defer keys.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, keys.URL, http.StatusFound)
	}))
	defer redirect.Close()

	st := newStore(redirect.URL)
	if st.fetch() {
		t.Fatal("redirect fetch reported success")
	}
	if !st.stale() {
		t.Fatal("store not stale after redirect-only endpoint")
	}
}

func TestStaleness(t *testing.T) {
	f := newFixture(t)
	stalenessBak := stalenessLimit
	stalenessLimit = 40 * time.Millisecond
	t.Cleanup(func() { stalenessLimit = stalenessBak })

	if f.store.stale() {
		t.Fatal("stale right after a good fetch")
	}
	time.Sleep(80 * time.Millisecond)
	if !f.store.stale() {
		t.Fatal("not stale after staleness window")
	}
	if got := f.checkValid(f.ecKey); got != http.StatusServiceUnavailable {
		t.Fatalf("stale check: got %d, want 503", got)
	}
	if !f.store.fetch() {
		t.Fatal("refetch failed")
	}
	if got := f.checkValid(f.ecKey); got != http.StatusOK {
		t.Fatalf("after refetch: got %d, want 200", got)
	}
}

func TestNeverFetchedIs503(t *testing.T) {
	// A key server that never answers keeps every check at 503, fast.
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(30 * time.Second)
	}))
	defer slow.Close()

	f := newFixture(t)
	f.server.store = newStore(slow.URL)
	start := time.Now()
	for i := 0; i < 3; i++ {
		if got := f.checkValid(f.ecKey); got != http.StatusServiceUnavailable {
			t.Fatalf("unreachable key server: got %d, want 503", got)
		}
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("checks took %v, want fast failure", d)
	}
}

func TestKidMissFetchOncePerSecond(t *testing.T) {
	f := newFixture(t)
	kidMissBak := kidMissWindow
	kidMissWindow = 60 * time.Millisecond
	t.Cleanup(func() { kidMissWindow = kidMissBak })

	// Empty set in the store.
	f.ks.publishRaw(http.StatusOK, []byte(`{"keys":[]}`))
	if !f.store.fetch() {
		t.Fatal("fetch failed")
	}
	// The key shows up on the server; a kid-miss refresh picks it up.
	f.publish(f.ecKey)
	tok := f.token(f.ecKey, f.basePayload())
	if got := f.checkResult(tok); got != http.StatusOK {
		t.Fatalf("after kid-miss refresh: got %d, want 200", got)
	}

	// Rate limit: rapid refreshForKid calls cause at most one fetch.
	f.ks.publishRaw(http.StatusOK, []byte(`{"keys":[]}`))
	if !f.store.fetch() {
		t.Fatal("fetch failed")
	}
	hits := f.ks.requestCount()
	f.store.kidMu.Lock()
	f.store.lastKidFetch = time.Now()
	f.store.kidMu.Unlock()
	for i := 0; i < 5; i++ {
		f.store.refreshForKid()
	}
	if n := f.ks.requestCount(); n != hits {
		t.Fatalf("rate-limited refreshes caused %d fetches, want 0", n-hits)
	}
	time.Sleep(80 * time.Millisecond)
	f.store.refreshForKid()
	if n := f.ks.requestCount(); n != hits+1 {
		t.Fatalf("after window: %d fetches, want 1", n-hits)
	}
}

func TestKidMissCheckWaitsForFetch(t *testing.T) {
	withShortTimings(t)
	f := newFixture(t)
	f.ks.publishRaw(http.StatusOK, []byte(`{"keys":[]}`))
	if !f.store.fetch() {
		t.Fatal("fetch failed")
	}
	go func() {
		time.Sleep(100 * time.Millisecond)
		f.publish(f.ecKey)
	}()
	f.checkValid(f.ecKey) // kid-miss fetch sees the empty set
	time.Sleep(120 * time.Millisecond)
	if got := f.checkValid(f.ecKey); got != http.StatusOK {
		t.Fatalf("check after kid-miss fetch: got %d, want 200", got)
	}
}

func TestKidMissCheckWaitsForSlowFetch(t *testing.T) {
	f := newFixture(t)
	// A known kid is answered instantly even while the server hangs.
	f.ks.mu.Lock()
	f.ks.delay = 300 * time.Millisecond
	f.ks.mu.Unlock()

	start := time.Now()
	code := f.checkValid(f.ecKey)
	dur := time.Since(start)
	if code != http.StatusOK {
		t.Fatalf("known kid with hanging server: got %d, want 200", code)
	}
	if dur > 100*time.Millisecond {
		t.Fatalf("known-kid check took %v, want instant", dur)
	}

	// An unknown kid makes the check wait for the fetch (which times out
	// at fetchTimeout, then the kid is still unknown -> 401).
	rogue := newKeyFixture(t, "ES256", "kid-rogue")
	start = time.Now()
	if got := f.checkResult(f.token(rogue, f.basePayload())); got != http.StatusUnauthorized {
		t.Fatalf("unknown kid: got %d, want 401", got)
	}
	if dur := time.Since(start); dur < 250*time.Millisecond {
		t.Fatalf("unknown-kid check took %v, want it to wait for the fetch", dur)
	}
}

func TestPeriodicRefreshLoop(t *testing.T) {
	withShortTimings(t)
	f := newFixture(t)
	f.server.store.start(testCtx(t))
	newK := newKeyFixture(t, "ES256", "kid-new")
	f.publish(f.ecKey, newK)
	waitFor(t, func() bool { return f.checkValid(newK) == http.StatusOK },
		"periodic refresh to pick up a new kid")

	// And removal is noticed within the 6 s bound (5 s refresh in production).
	f.publish(f.ecKey)
	waitFor(t, func() bool { return f.checkValid(newK) == http.StatusUnauthorized },
		"periodic refresh to drop a removed kid")
}

func TestRetryLoopAfterFailure(t *testing.T) {
	withShortTimings(t)
	f := newFixture(t)
	f.ks.publishRaw(http.StatusServiceUnavailable, nil)
	st := newStore(f.url)
	f.server.store = st
	st.start(testCtx(t))
	if got := f.checkValid(f.ecKey); got != http.StatusServiceUnavailable {
		t.Fatalf("key server down: got %d, want 503", got)
	}
	// Recovery is picked up on the fast retry.
	f.publish(f.ecKey)
	waitFor(t, func() bool { return f.checkValid(f.ecKey) == http.StatusOK },
		"retry loop recovery")
}

func TestAnswersWithoutKeyServer(t *testing.T) {
	f := newFixture(t)
	f.server.store = newStore("http://127.0.0.1:1/jwks.json")
	f.server.store.start(testCtx(t))
	if got := f.checkValid(f.ecKey); got != http.StatusServiceUnavailable {
		t.Fatalf("dead key server: got %d, want 503", got)
	}
}

func TestEmptyKeySetValid(t *testing.T) {
	f := newFixture(t)
	f.ks.publishRaw(http.StatusOK, []byte(`{"keys":[]}`))
	if !f.store.fetch() {
		t.Fatal("empty key set reported invalid")
	}
	if f.store.stale() {
		t.Fatal("store stale after good fetch")
	}
	if got := f.checkValid(f.ecKey); got != http.StatusUnauthorized {
		t.Fatalf("empty set: got %d, want 401", got)
	}
}

func TestLoadSmoke(t *testing.T) {
	// 16 clients hammering ES256 checks.
	f := newFixture(t)
	tok := f.token(f.ecKey, f.basePayload())
	const workers, iters = 16, 25
	ch := make(chan int, workers*iters)
	for i := 0; i < workers; i++ {
		go func() {
			for j := 0; j < iters; j++ {
				ch <- f.checkResult(tok)
			}
		}()
	}
	for i := 0; i < workers*iters; i++ {
		if code := <-ch; code != http.StatusOK {
			t.Fatalf("load check: got %d, want 200", code)
		}
	}
}
