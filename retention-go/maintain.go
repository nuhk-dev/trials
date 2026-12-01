package main

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func (s *Service) maintainLoop() {
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for range t.C {
		s.maintainOnce()
	}
}

func (s *Service) maintainOnce() {
	s.mu.Lock()
	if s.damaged || !s.policySet || s.policy == nil {
		s.mu.Unlock()
		return
	}
	pol := s.policy
	s.mu.Unlock()

	snap := s.snap.Load()
	if snap == nil || len(snap.Segments) == 0 {
		return
	}

	clock, clockOK := readClock(s.clockFile)
	now := clock
	nowValid := clockOK
	if clockOK {
		// Never let the clock run more than ten minutes past the end of
		// the newest piece of video, no matter what the clock file says.
		maxEnd := snap.Segments[0].End()
		for _, seg := range snap.Segments {
			if e := seg.End(); e > maxEnd {
				maxEnd = e
			}
		}
		limit := maxEnd + 600000
		if limit < maxEnd {
			limit = math.MaxInt64
		}
		if now > limit {
			now = limit
		}
	}

	tried := make(map[string]struct{}, 16)

	// Rule 3: age. Independent of free space.
	if nowValid {
		for _, seg := range snap.Segments {
			if olderThan(now, seg.End(), secToMs(pol.ruleFor(seg.Camera).Max)) {
				p := s.segPath(seg)
				if _, done := tried[p]; done {
					continue
				}
				tried[p] = struct{}{}
				s.deleteSegment(seg)
			}
		}
	}

	// Rule 2: space.
	s.spacePass(pol, snap, now, nowValid, tried)
}

func (s *Service) spacePass(pol *Policy, snap *Snapshot, now int64, nowValid bool, tried map[string]struct{}) {
	free, ok := diskFree(s.videoDir)
	if !ok {
		return
	}
	reserve := uint64(pol.Reserve)
	if free >= reserve {
		return
	}

	try := func(seg Segment) bool {
		p := s.segPath(seg)
		if _, done := tried[p]; done {
			return false
		}
		tried[p] = struct{}{}
		if !s.deleteSegment(seg) {
			return false
		}
		f, ok := diskFree(s.videoDir)
		if !ok {
			return true // cannot verify: stop rather than delete blindly
		}
		free = f
		return free >= reserve
	}

	// First pass: only segments that ended more than min ago.
	if nowValid {
		for _, seg := range snap.Segments {
			if olderThan(now, seg.End(), secToMs(pol.ruleFor(seg.Camera).Min)) {
				if try(seg) {
					return
				}
			}
		}
	}
	// Second pass: the rest, still oldest first.
	for _, seg := range snap.Segments {
		if try(seg) {
			return
		}
	}
}

// deleteSegment re-checks holds and file type under the lock, so a hold that
// has been answered 200 can never lose a segment to an in-flight deletion.
func (s *Service) deleteSegment(seg Segment) bool {
	path := s.segPath(seg)
	camDir := filepath.Join(s.videoDir, seg.Camera)

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.damaged || !s.policySet {
		return false
	}
	if holdsOverlap(s.holds, seg) {
		return false
	}
	ci, err := os.Lstat(camDir)
	if err != nil || !ci.IsDir() || ci.Mode()&os.ModeSymlink != 0 {
		return false
	}
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return true
		}
		return false
	}
	if !fi.Mode().IsRegular() {
		return false
	}
	if err := os.Remove(path); err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	return true
}

func (s *Service) segPath(seg Segment) string {
	return filepath.Join(s.videoDir, seg.Camera, fmt.Sprintf("%013d-%d.mp4", seg.Start, seg.Length))
}

func readClock(path string) (int64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	text := strings.TrimSpace(string(b))
	if text == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func secToMs(sec int64) int64 {
	if sec <= 0 {
		return 0
	}
	if sec > math.MaxInt64/1000 {
		return math.MaxInt64
	}
	return sec * 1000
}

// olderThan reports now > end+age without overflowing on a wild clock.
func olderThan(now, end, age int64) bool {
	if age < 0 {
		age = 0
	}
	limit := end + age
	if limit < end { // overflow: no int64 time can exceed the threshold
		return false
	}
	return now > limit
}

// diskFree is what an unprivileged writer can still add to the filesystem.
func diskFree(path string) (uint64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, false
	}
	avail := uint64(st.Bavail)
	bsize := uint64(st.Bsize)
	if bsize != 0 && avail > math.MaxUint64/bsize {
		return math.MaxUint64, true
	}
	return avail * bsize, true
}
