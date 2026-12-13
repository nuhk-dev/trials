package main

import "testing"

func mkSeg(cam string, start, length, size int64) seg {
	return seg{
		Camera: cam,
		Start:  start,
		Length: length,
		Size:   size,
		Path:   cam + "/" + string(rune('a'+int(start%26))) + ".mp4",
	}
}

func paths(ss []seg) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, s.Path)
	}
	return out
}

func TestEffClockCap(t *testing.T) {
	if got := effClock(5000, true, 1000); got != 601000 {
		t.Fatalf("cap: %d", got)
	}
	if got := effClock(1000, true, 5000); got != 1000 {
		t.Fatalf("no cap when clock is behind: %d", got)
	}
	if got := effClock(999, false, 5000); got != 0 {
		t.Fatalf("unusable clock: %d", got)
	}
	if got := effClock(999, true, 0); got != 999 {
		t.Fatalf("no segments: %d", got)
	}
}

func TestPlanAge(t *testing.T) {
	// cam "a": max 60 s. cam "b": max 10 s
	segs := []seg{
		{Camera: "a", Start: 1_000_000, Length: 1000, Size: 10, Path: "a/1.mp4", Lim: Limits{Min: 0, Max: 60}},
		{Camera: "b", Start: 1_000_000, Length: 1000, Size: 10, Path: "b/1.mp4", Lim: Limits{Min: 0, Max: 10}},
		{Camera: "b", Start: 2_000_000, Length: 1000, Size: 10, Path: "b/2.mp4", Lim: Limits{Min: 0, Max: 10}},
	}
	eff := int64(1_015_000) // 14s after a/1 end, 14s after b/1 end, way before b/2
	got := paths(planDeletions(segs, true, eff, 1<<40, 0))
	if len(got) != 1 || got[0] != "b/1.mp4" {
		t.Fatalf("age plan: %v", got)
	}
}

func TestPlanAgeSkipsHeld(t *testing.T) {
	segs := []seg{
		{Camera: "b", Start: 1_000_000, Length: 1000, Size: 10, Path: "b/1.mp4", Held: true, Lim: Limits{Max: 1}},
	}
	if got := planDeletions(segs, true, 9_000_000, 1<<40, 0); len(got) != 0 {
		t.Fatalf("held segment must never be deleted: %v", paths(got))
	}
}

func TestPlanSpaceOldestFirstMinEligible(t *testing.T) {
	// all min-eligible (min=0); free 100, reserve 100+1500; sizes 1000 each
	segs := []seg{
		{Camera: "a", Start: 5_000, Length: 1000, Size: 1000, Path: "a/mid.mp4", Lim: Limits{Min: 0, Max: 1 << 40}},
		{Camera: "a", Start: 1_000, Length: 1000, Size: 1000, Path: "a/old.mp4", Lim: Limits{Min: 0, Max: 1 << 40}},
		{Camera: "a", Start: 9_000, Length: 1000, Size: 1000, Path: "a/new.mp4", Lim: Limits{Min: 0, Max: 1 << 40}},
	}
	got := paths(planDeletions(segs, true, 1_000_000, 100, 1600))
	if len(got) != 2 || got[0] != "a/old.mp4" || got[1] != "a/mid.mp4" {
		t.Fatalf("space plan: %v", got)
	}
}

func TestPlanSpaceMinFirstOverOldest(t *testing.T) {
	// min = 100 s. The overall oldest segment is long and inside min; the
	// younger one is past min: the younger must go first.
	const base = 1_000_000
	segs := []seg{
		{Camera: "a", Start: base - 200_000, Length: 199_000, Size: 1000, Path: "a/long.mp4", Lim: Limits{Min: 100, Max: 1 << 40}},
		{Camera: "a", Start: base - 150_000, Length: 1_000, Size: 1000, Path: "a/past.mp4", Lim: Limits{Min: 100, Max: 1 << 40}},
	}
	got := paths(planDeletions(segs, true, base, 100, 1100))
	if len(got) != 1 || got[0] != "a/past.mp4" {
		t.Fatalf("min-eligible first: %v", got)
	}
}

func TestPlanSpaceFallsBackToRest(t *testing.T) {
	// nothing past min; reserve needs 1500, two segments of 1000: both go, oldest first
	segs := []seg{
		{Camera: "a", Start: 1_000, Length: 1000, Size: 1000, Path: "a/1.mp4", Lim: Limits{Min: 1 << 30, Max: 1 << 40}},
		{Camera: "a", Start: 2_000, Length: 1000, Size: 1000, Path: "a/2.mp4", Lim: Limits{Min: 1 << 30, Max: 1 << 40}},
	}
	got := paths(planDeletions(segs, true, 10_000, 100, 1600))
	if len(got) != 2 || got[0] != "a/1.mp4" || got[1] != "a/2.mp4" {
		t.Fatalf("fallback pass: %v", got)
	}
}

func TestPlanSpaceSkipsHeld(t *testing.T) {
	segs := []seg{
		{Camera: "a", Start: 1_000, Length: 1000, Size: 1000, Path: "a/held.mp4", Held: true},
		{Camera: "a", Start: 2_000, Length: 1000, Size: 1000, Path: "a/free.mp4", Lim: Limits{Min: 0}},
	}
	got := paths(planDeletions(segs, true, 10_000, 100, 5000))
	if len(got) != 1 || got[0] != "a/free.mp4" {
		t.Fatalf("held skipped: %v", got)
	}
}

func TestPlanClockUnusableNoAgeAllInsideMin(t *testing.T) {
	// clock unusable: age deletes nothing; every segment counts as inside min,
	// so space falls straight to the rest pass, oldest first.
	segs := []seg{
		{Camera: "a", Start: 1_000, Length: 1000, Size: 1000, Path: "a/1.mp4", Lim: Limits{Min: 0, Max: 0}},
		{Camera: "a", Start: 2_000, Length: 1000, Size: 1000, Path: "a/2.mp4", Lim: Limits{Min: 0, Max: 0}},
	}
	got := paths(planDeletions(segs, false, 0, 100, 1100))
	if len(got) != 1 || got[0] != "a/1.mp4" {
		t.Fatalf("unusable clock plan: %v", got)
	}
}

func TestPlanAgeUsesFreedBeforeSpace(t *testing.T) {
	// age pass frees 1000, reserve gap is 500: space pass must not delete more
	segs := []seg{
		{Camera: "a", Start: 0, Length: 1000, Size: 1000, Path: "a/old.mp4", Lim: Limits{Min: 0, Max: 0}},
		{Camera: "a", Start: 5_000, Length: 1000, Size: 1000, Path: "a/new.mp4", Lim: Limits{Min: 0, Max: 1 << 40}},
	}
	got := paths(planDeletions(segs, true, 10_000, 100, 600))
	if len(got) != 1 || got[0] != "a/old.mp4" {
		t.Fatalf("age frees enough: %v", got)
	}
}

func TestLimitsFor(t *testing.T) {
	pol := &Policy{Cameras: map[string]Limits{"*": {Min: 1, Max: 2}, "c1": {Min: 5, Max: 6}}}
	if limitsFor(pol, "c1") != (Limits{Min: 5, Max: 6}) {
		t.Fatal("named camera")
	}
	if limitsFor(pol, "other") != (Limits{Min: 1, Max: 2}) {
		t.Fatal("star camera")
	}
}
