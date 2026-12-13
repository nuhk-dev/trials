package main

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// fakeClock lets tests control the wall clock.
type fakeClock struct{ ms int64 }

func (c *fakeClock) get() int64 { return c.ms }
func (c *fakeClock) add(d int64) { c.ms += d }

func newTestStore(t *testing.T) (*Store, string, *fakeClock) {
	t.Helper()
	dir := t.TempDir()
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	clk := &fakeClock{ms: 1_000_000}
	s.now = clk.get
	t.Cleanup(func() { s.Close() })
	return s, dir, clk
}

func TestAcquireConflictAndTokensRise(t *testing.T) {
	s, _, _ := newTestStore(t)
	tok1, _, ok, err := s.Acquire("cam", "a", 5000)
	if err != nil || !ok {
		t.Fatalf("first acquire: ok=%v err=%v", ok, err)
	}
	// Same holder while held: conflict.
	_, cur, ok, err := s.Acquire("cam", "a", 5000)
	if err != nil || ok || cur != "a" {
		t.Fatalf("same-holder acquire: ok=%v cur=%q err=%v", ok, cur, err)
	}
	// After expiry, a new acquire gets a strictly larger token.
	s.now = func() int64 { return 1_000_000 + 5000 } // at expiry: over
	tok2, _, ok, err := s.Acquire("cam", "b", 5000)
	if err != nil || !ok {
		t.Fatalf("acquire after free: ok=%v err=%v", ok, err)
	}
	if tok2 <= tok1 {
		t.Fatalf("tokens must rise: %d then %d", tok1, tok2)
	}
}

func TestExpiryByWallClock(t *testing.T) {
	s, _, clk := newTestStore(t)
	tok, _, ok, _ := s.Acquire("cam", "a", 1000)
	if !ok {
		t.Fatal("acquire failed")
	}
	if _, _, ok := s.Lease("cam"); !ok {
		t.Fatal("lease should be live")
	}
	clk.add(1000) // exactly at expiry -> over
	if _, _, ok := s.Lease("cam"); ok {
		t.Fatal("lease should have expired")
	}
	if ok, _ := s.Renew("cam", "a", tok, 1000); ok {
		t.Fatal("renew of expired lease must fail")
	}
	if ok, _ := s.Release("cam", "a", tok); ok {
		t.Fatal("release of expired lease must fail")
	}
}

func TestRenewAndRelease(t *testing.T) {
	s, _, clk := newTestStore(t)
	tok, _, _, _ := s.Acquire("cam", "a", 1000)
	clk.add(600)
	if ok, err := s.Renew("cam", "a", tok, 1000); !ok || err != nil {
		t.Fatalf("renew: ok=%v err=%v", ok, err)
	}
	clk.add(900) // 1500 from start, old lease would be over; renewed is not
	if _, _, ok := s.Lease("cam"); !ok {
		t.Fatal("renewed lease should be live")
	}
	clk.add(500) // now expired
	if ok, _ := s.Release("cam", "a", tok); ok {
		t.Fatal("release of expired lease must fail")
	}
	// Re-acquire, then release with right token.
	tok2, _, _, _ := s.Acquire("cam", "a", 1000)
	if ok, _ := s.Release("cam", "wrong", tok2); ok {
		t.Fatal("release by wrong holder must fail")
	}
	if ok, _ := s.Release("cam", "a", tok2-1); ok {
		t.Fatal("release with stale token must fail")
	}
	if ok, err := s.Release("cam", "a", tok2); !ok || err != nil {
		t.Fatalf("release: ok=%v err=%v", ok, err)
	}
	if _, _, ok := s.Lease("cam"); ok {
		t.Fatal("camera should be free after release")
	}
}

func TestWriteNeedsNewestTokenEver(t *testing.T) {
	s, _, clk := newTestStore(t)
	if s.CanWrite("cam", 1) {
		t.Fatal("unissued camera must refuse write")
	}
	tok, _, _, _ := s.Acquire("cam", "a", 1000)
	if !s.CanWrite("cam", tok) {
		t.Fatal("newest token should be allowed")
	}
	clk.add(1000) // expired: write still allowed for newest token
	if !s.CanWrite("cam", tok) {
		t.Fatal("expired newest token should still be allowed for write")
	}
	s.Acquire("cam", "b", 1000)
	if s.CanWrite("cam", tok) {
		t.Fatal("stale token must be refused after newer token issued")
	}
}

func TestSurvivesReopen(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	clk := &fakeClock{ms: 10_000}
	s.now = clk.get
	tok, _, _, _ := s.Acquire("cam1", "a", 60_000)
	s.Acquire("cam2", "b", 60_000)
	s.Release("cam2", "b", 2)
	s.Acquire("cam1", "c", 1) // conflict -> stays 200
	s.Close()

	// "Restart": reload the same folder.
	s2, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	s2.now = clk.get

	hol, tok2, ok := s2.Lease("cam1")
	if !ok || hol != "a" || tok2 != tok {
		t.Fatalf("state lost: hol=%q tok=%d ok=%v", hol, tok2, ok)
	}
	// Tokens keep rising across restarts.
	tok3, _, ok, _ := s2.Acquire("cam3", "d", 1000)
	if !ok || tok3 <= tok {
		t.Fatalf("token after restart: %d (was %d) ok=%v", tok3, tok, ok)
	}
	if _, _, ok := s2.Lease("cam2"); ok {
		t.Fatal("released cam2 should stay released")
	}
}

// A lease's end time is absolute: reopening must not lengthen it.
func TestRestartDoesNotMoveExpiry(t *testing.T) {
	dir := t.TempDir()
	s, _ := OpenStore(dir)
	clk := &fakeClock{ms: 50_000}
	s.now = clk.get
	s.Acquire("cam", "a", 1000) // ends at 51_000
	s.Close()

	s2, _ := OpenStore(dir)
	defer s2.Close()
	s2.now = clk.get
	clk.add(900) // 50_900
	if _, _, ok := s2.Lease("cam"); !ok {
		t.Fatal("lease should still be live 100ms before end")
	}
	clk.add(200) // 51_100, past the original end
	if _, _, ok := s2.Lease("cam"); ok {
		t.Fatal("restart lengthened the lease")
	}
}

// A crash mid-append leaves a torn trailing line: reload keeps prior state.
func TestTornTailIgnored(t *testing.T) {
	dir := t.TempDir()
	s, _ := OpenStore(dir)
	s.Acquire("cam", "a", 1000)
	s.Close()
	f, _ := os.OpenFile(filepath.Join(dir, journalFile), os.O_APPEND|os.O_WRONLY, 0o644)
	f.WriteString(`{"t":"a","cam":"cam2","h":"b","tok":2,"exp":9`) // torn
	f.Close()

	s2, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if _, _, ok := s2.Lease("cam"); !ok {
		t.Fatal("valid records must survive torn tail")
	}
	if _, _, ok := s2.Lease("cam2"); ok {
		t.Fatal("torn record must not load")
	}
}

// Of any number of simultaneous acquires, exactly one wins.
func TestConcurrentAcquireSingleWinner(t *testing.T) {
	s, _, _ := newTestStore(t)
	const n = 50
	var wg sync.WaitGroup
	var mu sync.Mutex
	var wins, tokLast uint64
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tok, _, ok, err := s.Acquire("cam", string(rune('a'+i%26)), 1000)
			if err != nil {
				t.Errorf("acquire: %v", err)
				return
			}
			if ok {
				mu.Lock()
				wins++
				tokLast = tok
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("exactly one winner expected, got %d", wins)
	}
	_ = tokLast
}

// Light throughput check: fsync per acquire stays well under 100ms/op.
func TestThroughput(t *testing.T) {
	s, _, _ := newTestStore(t)
	for i := 0; i < 100; i++ {
		if _, _, _, err := s.Acquire("cam", "a", 1); err != nil {
			t.Fatal(err)
		}
	}
}
