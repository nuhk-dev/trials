package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func setPolicy(t *testing.T, e *testEnv, body string) {
	t.Helper()
	if rec := do(e.s, "PUT", "/policy", body); rec.Code != 200 {
		t.Fatalf("policy %d: %s", rec.Code, rec.Body)
	}
}

// TestAgeDeletion: a segment past max is deleted by one sweep; a young one
// and a held one survive.
func TestAgeDeletion(t *testing.T) {
	e := newTestEnv(t)
	setPolicy(t, e, `{"reserve":0,"cameras":{"*":{"min":0,"max":10}}}`)
	do(e.s, "PUT", "/hold", `{"id":"h","camera":"c1","from":`+fmt.Sprint(testClock-60_000)+`,"to":`+fmt.Sprint(testClock)+`}`)

	heldOld := addSeg(t, e.video, "c1", testClock-60_000, 1000, 10) // ended 59s ago, but held
	oldFree := addSeg(t, e.video, "c2", testClock-60_000, 1000, 10) // same but not held
	young := addSeg(t, e.video, "c2", testClock-5_000, 1000, 10)    // ended 4s ago
	e.s.sweep()
	if _, err := os.Stat(oldFree); err == nil {
		t.Fatal("past-max segment survived")
	}
	if _, err := os.Stat(heldOld); err != nil {
		t.Fatal("held segment deleted by age rule")
	}
	if _, err := os.Stat(young); err != nil {
		t.Fatal("young segment deleted")
	}
}

// TestClockAheadCapped: with the clock 20 minutes ahead, the effective time
// is capped 10 minutes after the newest segment end (rule 4).
func TestClockAheadCapped(t *testing.T) {
	e := newTestEnv(t)
	setPolicy(t, e, `{"reserve":0,"cameras":{"*":{"min":0,"max":600}}}`)
	writeClock(t, e.clock, testClock+1_200_000) // clock says 20 min later

	newest := addSeg(t, e.video, "c1", testClock, 1000, 10) // ends at testClock+1000
	older := addSeg(t, e.video, "c1", testClock-180_000, 1000, 10)
	e.s.sweep()
	// capped now = newestEnd + 600000 -> older ended >600s before that -> gone
	if _, err := os.Stat(older); err == nil {
		t.Fatal("older segment should be deleted")
	}
	// newest is exactly 600s under the cap, not "more than" -> stays
	if _, err := os.Stat(newest); err != nil {
		t.Fatal("newest segment deleted despite clock cap")
	}
}

// TestBadClock: unreadable clock -> no age deletions, every segment counts
// as inside its min; space deletions still run from "the rest", oldest first.
func TestBadClock(t *testing.T) {
	e := newTestEnv(t)
	setPolicy(t, e, `{"reserve":100000,"cameras":{"*":{"min":3600,"max":3660}}}`)
	os.WriteFile(e.clock, []byte("banana"), 0o644)

	ancient := addSeg(t, e.video, "c1", testClock-7_200_000, 1000, 10) // way past max
	young := addSeg(t, e.video, "c1", testClock-1_000, 1000, 10)

	// reserve 0: only the age rule could delete ancient -> it must not
	e.s.sweep()
	if _, err := os.Stat(ancient); err != nil {
		t.Fatal("deleted for age with unreadable clock")
	}
	// space rule: nothing ended more than min ago, so phase 2 deletes the
	// oldest anyway
	forceShort(t, e)
	e.s.sweep()
	if _, err := os.Stat(ancient); err == nil {
		t.Fatal("space rule did not delete (phase 2)")
	}
	if _, err := os.Stat(young); err != nil {
		t.Fatal("young segment deleted with unreadable clock")
	}
}

// TestSpaceOrderOldestFirst: reserve forces one deletion at a time; order is
// oldest start across cameras, and min-elapsed segments go first.
func TestSpaceOrderOldestFirst(t *testing.T) {
	e := newTestEnv(t)
	setPolicy(t, e, `{"reserve":100000,"cameras":{"*":{"min":30,"max":100000}}}`)

	// x has the globally oldest start but a long length, so it ended only
	// 25s ago and is still inside min=30.
	x := addSeg(t, e.video, "b", testClock-40_000, 15_000, 4096)
	// y starts later but ended 34s ago -> past min, so it must go first.
	y := addSeg(t, e.video, "a", testClock-35_000, 1_000, 4096)
	// z is the newest of all.
	z := addSeg(t, e.video, "a", testClock-5_000, 1_000, 4096)

	forceShort(t, e)
	e.s.sweep() // phase 1: only y is past min -> y goes even though x is older
	if _, err := os.Stat(y); err == nil {
		t.Fatal("min-past segment not deleted first")
	}
	forceShort(t, e)
	e.s.sweep() // phase 2: now the rest, oldest start first -> x
	if _, err := os.Stat(x); err == nil {
		t.Fatal("oldest start not deleted in phase 2")
	}
	if _, err := os.Stat(z); err != nil {
		t.Fatal("newest deleted early")
	}
}

// fakeDisk models a disk where free space only grows by deleting segments.
type fakeDisk struct {
	video   string
	base    int64 // free when all segments still exist
	initial int64
}

func (f *fakeDisk) free(string) (int64, bool) {
	_, cur, _ := scanStatus(f.video, nil)
	return f.base + (f.initial - cur), true
}

// forceShort makes the disk read as one byte under the policy reserve; it
// recovers as segments are deleted, like a real disk.
func forceShort(t *testing.T, e *testEnv) {
	t.Helper()
	e.s.mu.Lock()
	reserve := e.s.policy.Reserve
	e.s.mu.Unlock()
	if reserve == 0 {
		t.Fatal("policy reserve must be > 0 to force short")
	}
	_, initial, _ := scanStatus(e.video, nil)
	fd := &fakeDisk{video: e.video, base: reserve - 1, initial: initial}
	e.s.freeFn = fd.free
}

// TestHeldNeverDeleted: short space cannot touch overlapping segments.
func TestHeldNeverDeleted(t *testing.T) {
	e := newTestEnv(t)
	setPolicy(t, e, `{"reserve":100000,"cameras":{"*":{"min":0,"max":0}}}`)
	do(e.s, "PUT", "/hold", `{"id":"h","camera":"c1","from":`+fmt.Sprint(testClock-1_000_000)+`,"to":`+fmt.Sprint(testClock+1_000_000)+`}`)

	held1 := addSeg(t, e.video, "c1", testClock-50_000, 1000, 4096)
	held2 := addSeg(t, e.video, "c1", testClock-40_000, 1000, 4096)
	forceShort(t, e)
	e.s.sweep()
	if _, err := os.Stat(held1); err != nil {
		t.Fatal("held segment deleted by space rule")
	}
	if _, err := os.Stat(held2); err != nil {
		t.Fatal("held segment deleted (age rule, max=0)")
	}
	// remove the hold: age rule (max=0) now takes them
	do(e.s, "DELETE", "/hold/h", "")
	e.s.sweep()
	if _, err := os.Stat(held1); err == nil {
		t.Fatal("segment not deleted after hold removed")
	}
}

// TestUnremovableFileDoesNotStopOthers (rule 5).
func TestUnremovableFileDoesNotStopOthers(t *testing.T) {
	e := newTestEnv(t)
	setPolicy(t, e, `{"reserve":100000,"cameras":{"*":{"min":0,"max":0}}}`)
	// everything is past max=0; the oldest start sits in a locked camera
	locked := addSeg(t, e.video, "zzz", testClock-200_000, 1000, 4096)
	other := addSeg(t, e.video, "aaa", testClock-100_000, 1000, 4096)
	os.Chmod(filepath.Dir(locked), 0o500)
	defer os.Chmod(filepath.Dir(locked), 0o700)

	forceShort(t, e)
	e.s.sweep()
	if _, err := os.Stat(other); err == nil {
		t.Fatal("deletable segment survived next to an unremovable one")
	}
	if _, err := os.Stat(locked); err != nil {
		t.Fatal("locked file vanished?")
	}
}

// TestSweepIdleWhenStopped: stopped state deletes nothing at all.
func TestSweepIdleWhenStopped(t *testing.T) {
	e := newTestEnv(t)
	p := addSeg(t, e.video, "c1", testClock-10_000_000, 1000, 10)
	if d := e.s.sweep(); d <= 0 {
		t.Fatal("no interval")
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("segment deleted while no policy set")
	}
}
