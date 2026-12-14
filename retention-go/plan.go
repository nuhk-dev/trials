package main

import (
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

type seg struct {
	Camera string
	Start  int64
	Length int64
	Size   int64
	Path   string
	Held   bool
	Lim    Limits
}

// maxPlanPerCycle caps how many files one cycle may delete. The cycle runs
// every 200 ms, so this is ~1000 files/s: fast enough for the space and age
// rules, and slow enough that a hold answered while a big backlog is being
// deleted is seen by the next plan and the per-file check.
const maxPlanPerCycle = 200

// removeFile is a seam so tests can simulate files that cannot be deleted.
var removeFile = os.Remove

// readClock reads the current time in Unix ms. The clock is unusable when it
// is not a whole number (then n == 0, ok == false).
func readClock(path string) (int64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// statfsFree is what an ordinary user can still write to the disk.
func statfsFree(path string) int64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0
	}
	return int64(st.Bavail) * int64(st.Bsize)
}

// effClock never takes the time as later than 10 minutes after the end of
// the newest segment of any camera.
func effClock(clock int64, clockOK bool, newestEnd int64) int64 {
	if !clockOK {
		return 0
	}
	if newestEnd > 0 && clock > newestEnd+600000 {
		return newestEnd + 600000
	}
	return clock
}

func limitsFor(pol *Policy, camera string) Limits {
	if l, ok := pol.Cameras[camera]; ok {
		return l
	}
	return pol.Cameras["*"]
}

// planDeletions returns at most maxPlan segments to remove, oldest start
// first: first every non-held segment that ended more than its max ago (only
// when the clock is usable), then, while free stays under reserve, segments
// that ended more than their camera's min ago, and if those run out, the
// rest. Held segments and paths in failed (files a previous removal proved
// unremovable) are never in the plan: counting them toward the space budget
// would let the shortage stall on them.
func planDeletions(segs []seg, clockOK bool, eff int64, free, reserve int64, failed map[string]bool, maxPlan int) []seg {
	plan := make([]seg, 0, 16)
	if len(segs) == 0 {
		return plan
	}
	order := make([]int, len(segs))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(a, b int) bool {
		x, y := segs[order[a]], segs[order[b]]
		if x.Start != y.Start {
			return x.Start < y.Start
		}
		return x.Path < y.Path
	})
	picked := make([]bool, len(segs))
	freed := int64(0)
	add := func(i int) {
		picked[i] = true
		plan = append(plan, segs[i])
		freed += segs[i].Size
	}
	if clockOK {
		for _, i := range order {
			sg := &segs[i]
			if sg.Held || failed[sg.Path] {
				continue
			}
			if eff-(sg.Start+sg.Length) > sg.Lim.Max*1000 {
				add(i)
				if len(plan) >= maxPlan {
					return plan
				}
			}
		}
	}
	if free >= reserve {
		return plan
	}
	need := reserve - free - freed
	if need <= 0 {
		return plan
	}
	// first pass: only segments that ended more than their camera's min ago
	if clockOK {
		for _, i := range order {
			sg := &segs[i]
			if sg.Held || picked[i] || failed[sg.Path] {
				continue
			}
			if eff-(sg.Start+sg.Length) > sg.Lim.Min*1000 {
				add(i)
				need -= sg.Size
				if need <= 0 || len(plan) >= maxPlan {
					return plan
				}
			}
		}
	}
	// second pass: the rest, also oldest first
	for _, i := range order {
		sg := &segs[i]
		if sg.Held || picked[i] || failed[sg.Path] {
			continue
		}
		add(i)
		need -= sg.Size
		if need <= 0 || len(plan) >= maxPlan {
			break
		}
	}
	return plan
}
