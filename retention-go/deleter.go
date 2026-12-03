package main

import (
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type segKey struct {
	cam    string
	start  int64
	length int32
}

type delResult int

const (
	delSkip delResult = iota
	delOK
	delMissing
	delAbort
)

type msLimits struct{ min, max int64 }

type deleter struct {
	s    *Server
	gone map[segKey]time.Time // deleted (or found missing) since the snapshot was taken
	last *snapshot
}

func secToMs(s int64) int64 {
	if s > math.MaxInt64/1000 {
		return math.MaxInt64
	}
	return s * 1000
}

// readClock reads $CLOCK_FILE each time; ok=false if not a whole number.
func readClock(path string) (int64, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	t := strings.TrimSpace(string(data))
	if !isDigits(t) || len(t) > 18 {
		return 0, false
	}
	v, err := strconv.ParseInt(t, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func (s *Server) deleterLoop() {
	d := &deleter{s: s, gone: map[segKey]time.Time{}}
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for range t.C {
		d.tick()
	}
}

func (d *deleter) tick() {
	s := d.s
	s.mu.RLock()
	pol, gen, damaged := s.policy, s.gen, s.damaged
	s.mu.RUnlock()
	if damaged || pol == nil {
		return
	}
	snap := s.snap.Load()
	if snap == nil || len(snap.segs) == 0 {
		return
	}
	if snap != d.last {
		for k, t := range d.gone {
			if t.Before(snap.taken) {
				delete(d.gone, k)
			}
		}
		d.last = snap
	}

	clock, clockOK := readClock(s.clockFile)
	now := clock
	if clockOK {
		if limit := snap.maxEnd + 600000; now > limit {
			now = limit
		}
	}
	lims := make([]msLimits, len(snap.cams))
	for i, c := range snap.cams {
		l := pol.limitsFor(c)
		lims[i] = msLimits{secToMs(l.Min), secToMs(l.Max)}
	}

	// Rule 3: age.
	if clockOK {
		for i := range snap.segs {
			g := &snap.segs[i]
			if now-g.end() <= lims[g.cam].max {
				continue
			}
			if d.try(snap, g, gen) == delAbort {
				return
			}
		}
	}

	// Rule 2: space.
	free, err := freeBytes(s.videoDir)
	if err != nil || free >= pol.Reserve {
		return
	}
	need := pol.Reserve - free
	var freed int64
	for phase := 1; phase <= 2; phase++ {
		for i := range snap.segs {
			g := &snap.segs[i]
			inMin := !clockOK || now-g.end() <= lims[g.cam].min
			if (phase == 1) == inMin {
				continue
			}
			switch d.try(snap, g, gen) {
			case delAbort:
				return
			case delOK:
				freed += g.size
				if freed >= need {
					return // wait for the next tick to re-measure
				}
				if f, err := freeBytes(s.videoDir); err == nil && f >= pol.Reserve {
					return
				}
			}
		}
	}
}

func (d *deleter) try(snap *snapshot, g *seg, gen uint64) delResult {
	key := segKey{snap.cams[g.cam], g.start, g.length}
	if _, ok := d.gone[key]; ok {
		return delMissing
	}
	r := d.s.tryDelete(key.cam, g, gen)
	if r == delOK || r == delMissing {
		d.gone[key] = time.Now()
	}
	return r
}

// tryDelete removes one segment unless it is held. The hold check and the
// unlink happen under the read lock, so a hold answered 200 is always seen.
func (s *Server) tryDelete(cam string, g *seg, gen uint64) delResult {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.gen != gen || s.policy == nil {
		return delAbort
	}
	end := g.end()
	for _, h := range s.holdsByCam[cam] {
		if g.start < h.To && h.From < end {
			return delSkip
		}
	}
	camDir := filepath.Join(s.videoDir, cam)
	fi, err := os.Lstat(camDir)
	if err != nil {
		return delMissing
	}
	if !fi.IsDir() {
		return delSkip
	}
	p := filepath.Join(camDir, segName(g.start, g.length))
	fi, err = os.Lstat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return delMissing
		}
		return delSkip
	}
	if !fi.Mode().IsRegular() {
		return delSkip
	}
	if err := syscall.Unlink(p); err != nil {
		if err == syscall.ENOENT {
			return delMissing
		}
		return delSkip
	}
	return delOK
}
