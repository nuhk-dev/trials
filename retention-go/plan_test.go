package main

import (
	"fmt"
	"testing"
)

func paths(ss []seg) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, s.Path)
	}
	return out
}

func TestEffClockCap(t *testing.T) {
	if got := effClock(5_000_000, true, 1000); got != 601000 {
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
	got := paths(planDeletions(segs, true, eff, 1<<40, 0, nil, maxPlanPerCycle))
	if len(got) != 1 || got[0] != "b/1.mp4" {
		t.Fatalf("age plan: %v", got)
	}
}

func TestPlanAgeSkipsHeld(t *testing.T) {
	segs := []seg{
		{Camera: "b", Start: 1_000_000, Length: 1000, Size: 10, Path: "b/1.mp4", Held: true, Lim: Limits{Max: 1}},
	}
	if got := planDeletions(segs, true, 9_000_000, 1<<40, 0, nil, maxPlanPerCycle); len(got) != 0 {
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
	got := paths(planDeletions(segs, true, 1_000_000, 100, 1600, nil, maxPlanPerCycle))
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
	got := paths(planDeletions(segs, true, base, 100, 1100, nil, maxPlanPerCycle))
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
	got := paths(planDeletions(segs, true, 10_000, 100, 1600, nil, maxPlanPerCycle))
	if len(got) != 2 || got[0] != "a/1.mp4" || got[1] != "a/2.mp4" {
		t.Fatalf("fallback pass: %v", got)
	}
}

func TestPlanSpaceSkipsHeld(t *testing.T) {
	segs := []seg{
		{Camera: "a", Start: 1_000, Length: 1000, Size: 1000, Path: "a/held.mp4", Held: true},
		{Camera: "a", Start: 2_000, Length: 1000, Size: 1000, Path: "a/free.mp4", Lim: Limits{Min: 0}},
	}
	got := paths(planDeletions(segs, true, 10_000, 100, 5000, nil, maxPlanPerCycle))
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
	got := paths(planDeletions(segs, false, 0, 100, 1100, nil, maxPlanPerCycle))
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
	got := paths(planDeletions(segs, true, 10_000, 100, 600, nil, maxPlanPerCycle))
	if len(got) != 1 || got[0] != "a/old.mp4" {
		t.Fatalf("age frees enough: %v", got)
	}
}

func TestPlanSkipsFailed(t *testing.T) {
	// a/1.mp4 proved unremovable: it must not consume the space budget,
	// the whole shortage may not stall on it
	segs := []seg{
		{Camera: "a", Start: 1_000, Length: 1000, Size: 1000, Path: "a/1.mp4", Lim: Limits{Min: 0, Max: 1 << 40}},
		{Camera: "a", Start: 2_000, Length: 1000, Size: 1000, Path: "a/2.mp4", Lim: Limits{Min: 0, Max: 1 << 40}},
	}
	got := paths(planDeletions(segs, true, 10_000, 100, 1600, map[string]bool{"a/1.mp4": true}, maxPlanPerCycle))
	if len(got) != 1 || got[0] != "a/2.mp4" {
		t.Fatalf("failed file must not consume the budget: %v", got)
	}
}

func TestPlanAgeSkipsFailed(t *testing.T) {
	segs := []seg{
		{Camera: "a", Start: 0, Length: 1000, Size: 10, Path: "a/bad.mp4", Lim: Limits{Max: 0}},
		{Camera: "a", Start: 5_000, Length: 1000, Size: 10, Path: "a/old.mp4", Lim: Limits{Max: 0}},
	}
	got := paths(planDeletions(segs, true, 10_000, 1<<40, 0, map[string]bool{"a/bad.mp4": true}, maxPlanPerCycle))
	if len(got) != 1 || got[0] != "a/old.mp4" {
		t.Fatalf("age plan must skip failed: %v", got)
	}
}

func TestPlanCappedPerCycleOldestFirst(t *testing.T) {
	// 50 past-max segments; one cycle plans at most the 20 oldest
	segs := make([]seg, 0, 50)
	for i := 0; i < 50; i++ {
		segs = append(segs, seg{Camera: "a", Start: int64(i) * 1000, Length: 1000, Size: 10,
			Path: fmt.Sprintf("a/%d.mp4", i), Lim: Limits{Min: 0, Max: 0}})
	}
	got := planDeletions(segs, true, 10_000_000, 1<<40, 0, nil, 20)
	if len(got) != 20 {
		t.Fatalf("cap: %d", len(got))
	}
	if got[0].Start != 0 || got[19].Start != 19_000 {
		t.Fatalf("cap must take the oldest first: %s .. %s", got[0].Path, got[19].Path)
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
