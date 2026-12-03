package main

import (
	"cmp"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	clockCapMs   = 10 * 60 * 1000
	spaceEvery   = 100 * time.Millisecond
	scanEvery    = time.Second
	scanMinPause = 200 * time.Millisecond
)

// Seg is one segment found by a scan. Its file name is rebuilt from start
// and length, so no name string is kept per segment.
type Seg struct {
	cam    string
	start  int64
	length int64
	size   int64
}

func (g *Seg) end() int64 { return g.start + g.length }

func (g *Seg) name() string {
	st := strconv.FormatInt(g.start, 10)
	if len(st) < 13 {
		st = strings.Repeat("0", 13-len(st)) + st
	}
	return st + "-" + strconv.FormatInt(g.length, 10) + ".mp4"
}

// index is an immutable snapshot of all segments, sorted oldest start first.
type index struct {
	segs      []Seg
	gone      []atomic.Bool
	newestEnd int64
}

func validID(s string) bool {
	if len(s) < 1 || len(s) > 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// parseSegName accepts exactly "<13 digits>-<1..60000, no leading zero>.mp4".
func parseSegName(n string) (int64, int64, bool) {
	if !strings.HasSuffix(n, ".mp4") {
		return 0, 0, false
	}
	base := n[:len(n)-4]
	if len(base) < 15 || base[13] != '-' {
		return 0, 0, false
	}
	sp, lp := base[:13], base[14:]
	if !allDigits(sp) || !allDigits(lp) || len(lp) > 5 || lp[0] == '0' {
		return 0, 0, false
	}
	start, err := strconv.ParseInt(sp, 10, 64)
	if err != nil {
		return 0, 0, false
	}
	length, err := strconv.ParseInt(lp, 10, 64)
	if err != nil || length < 1 || length > 60000 {
		return 0, 0, false
	}
	return start, length, true
}

func isHeld(byCam map[string][]Hold, g *Seg) bool {
	for _, h := range byCam[g.cam] {
		if g.start < h.To && h.From < g.end() {
			return true
		}
	}
	return false
}

func secToMs(sec int64) int64 {
	if sec > math.MaxInt64/4000 {
		return math.MaxInt64 / 4
	}
	return sec * 1000
}

func camPolicy(p *Policy, cam string) CamPolicy {
	if c, ok := p.Cameras[cam]; ok {
		return c
	}
	return p.Cameras["*"]
}

func freeBytes(dir string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

// readClock reads the clock file; ok is false unless it is a whole number.
func (s *Server) readClock() (int64, bool) {
	b, err := os.ReadFile(s.clockFile)
	if err != nil {
		return 0, false
	}
	t := strings.TrimSpace(string(b))
	if !allDigits(t) {
		return 0, false
	}
	v, err := strconv.ParseInt(t, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// effectiveNow is the clock, never later than 10 minutes after the end of
// the newest segment.
func (s *Server) effectiveNow(idx *index) (int64, bool) {
	now, ok := s.readClock()
	if !ok {
		return 0, false
	}
	if len(idx.segs) > 0 && now > idx.newestEnd+clockCapMs {
		now = idx.newestEnd + clockCapMs
	}
	return now, true
}

func (s *Server) scanCamera(cam, camDir string, segs []Seg) []Seg {
	d, err := os.Open(camDir)
	if err != nil {
		return segs
	}
	defer d.Close()
	for {
		names, err := d.Readdirnames(4096)
		for _, n := range names {
			start, length, ok := parseSegName(n)
			if !ok {
				continue
			}
			fi, lerr := os.Lstat(filepath.Join(camDir, n))
			if lerr != nil || !fi.Mode().IsRegular() {
				continue
			}
			segs = append(segs, Seg{cam: cam, start: start, length: length, size: fi.Size()})
		}
		if err != nil || len(names) == 0 {
			break
		}
	}
	return segs
}

func (s *Server) scan(byCam map[string][]Hold) (*index, int64, int64, int64) {
	var segs []Seg
	root, err := os.Open(s.videoDir)
	if err == nil {
		cams, _ := root.Readdirnames(-1)
		root.Close()
		sort.Strings(cams)
		for _, cam := range cams {
			if !validID(cam) {
				continue
			}
			camDir := filepath.Join(s.videoDir, cam)
			fi, err := os.Lstat(camDir)
			if err != nil || !fi.IsDir() {
				continue // missing, not a directory, or a link
			}
			segs = s.scanCamera(cam, camDir, segs)
		}
	}
	slices.SortFunc(segs, func(a, b Seg) int {
		if c := cmp.Compare(a.start, b.start); c != 0 {
			return c
		}
		if c := cmp.Compare(a.cam, b.cam); c != 0 {
			return c
		}
		return cmp.Compare(a.length, b.length)
	})
	idx := &index{segs: segs, gone: make([]atomic.Bool, len(segs))}
	var total, held int64
	for i := range segs {
		g := &segs[i]
		if g.end() > idx.newestEnd {
			idx.newestEnd = g.end()
		}
		total += g.size
		if isHeld(byCam, g) {
			held++
		}
	}
	return idx, int64(len(segs)), total, held
}

const (
	resSkip = iota
	resDeleted
	resFailed
	resStop
)

const (
	reasonAge = iota
	reasonSpace
)

// unlinkSeg removes one segment file, never following links and never
// removing anything that is not a regular file in a real camera directory.
func (s *Server) unlinkSeg(g *Seg) int {
	camDir := filepath.Join(s.videoDir, g.cam)
	fi, err := os.Lstat(camDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return resDeleted
		}
		return resFailed
	}
	if !fi.IsDir() {
		return resFailed
	}
	path := filepath.Join(camDir, g.name())
	fi, err = os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return resDeleted
		}
		return resFailed
	}
	if !fi.Mode().IsRegular() {
		return resFailed
	}
	if err := syscall.Unlink(path); err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return resDeleted
		}
		return resFailed
	}
	return resDeleted
}

// tryDelete re-checks everything under s.mu right before the unlink, so a
// hold or policy answered before this point is always respected.
func (s *Server) tryDelete(idx *index, i int, reason int, now int64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.damaged || s.policy == nil {
		return resStop
	}
	g := &idx.segs[i]
	if isHeld(s.byCam, g) {
		return resSkip
	}
	switch reason {
	case reasonAge:
		if now-g.end() <= secToMs(camPolicy(s.policy, g.cam).Max) {
			return resSkip
		}
	case reasonSpace:
		free, err := freeBytes(s.videoDir)
		if err != nil || free >= s.policy.Reserve {
			return resStop
		}
	}
	r := s.unlinkSeg(g)
	if r == resDeleted {
		idx.gone[i].Store(true)
		if s.idx.Load() == idx {
			s.statMu.Lock()
			s.segCount--
			s.segBytes -= g.size
			s.statMu.Unlock()
		}
	}
	return r
}

func (s *Server) snapshot() (*Policy, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.policy, s.damaged || s.policy == nil
}

func (s *Server) ageTick(idx *index) {
	pol, stopped := s.snapshot()
	if stopped {
		return
	}
	now, ok := s.effectiveNow(idx)
	if !ok {
		return
	}
	for i := range idx.segs {
		if idx.gone[i].Load() {
			continue
		}
		g := &idx.segs[i]
		if now-g.end() <= secToMs(camPolicy(pol, g.cam).Max) {
			continue
		}
		if s.tryDelete(idx, i, reasonAge, now) == resStop {
			return
		}
	}
}

func (s *Server) spaceTick() {
	pol, stopped := s.snapshot()
	if stopped {
		return
	}
	free, err := freeBytes(s.videoDir)
	if err != nil || free >= pol.Reserve {
		return
	}
	idx := s.idx.Load()
	if idx == nil {
		return
	}
	now, ok := s.effectiveNow(idx)
	failed := make(map[int]bool)
	for pass := 0; pass < 2; pass++ {
		for i := range idx.segs {
			if idx.gone[i].Load() || failed[i] {
				continue
			}
			g := &idx.segs[i]
			if pass == 0 {
				// Only segments that ended more than min ago. With an
				// unreadable clock every segment counts as inside its min.
				if !ok || now-g.end() <= secToMs(camPolicy(pol, g.cam).Min) {
					continue
				}
			}
			switch s.tryDelete(idx, i, reasonSpace, now) {
			case resStop:
				return
			case resFailed:
				failed[i] = true
			}
		}
	}
	// Still short and the index is used up: ask for a fresh scan.
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

func (s *Server) spaceLoop() {
	t := time.NewTicker(spaceEvery)
	defer t.Stop()
	for range t.C {
		s.spaceTick()
	}
}

func (s *Server) scanLoop() {
	for {
		s.checkIntegrity()
		s.mu.Lock()
		byCam := s.byCam
		s.mu.Unlock()
		idx, n, total, held := s.scan(byCam)
		s.idx.Store(idx)
		s.statMu.Lock()
		s.segCount, s.segBytes, s.heldCount = n, total, held
		s.statMu.Unlock()
		s.ageTick(idx)
		time.Sleep(scanMinPause)
		select {
		case <-s.kick:
		case <-time.After(scanEvery - scanMinPause):
		}
	}
}
