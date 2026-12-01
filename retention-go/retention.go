package main

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func (s *service) loop() {
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	for range t.C {
		s.runCycle()
	}
}

// runCycle applies rule 3 (age) and then rule 2 (space).  Everything it acts
// on is derived from a fresh directory scan; holds and the policy are
// snapshotted, and any concurrent change aborts the cycle.
func (s *service) runCycle() {
	s.mu.Lock()
	stopped := s.damaged || !s.policySet
	s.mu.Unlock()
	if stopped {
		return
	}

	segs, err := s.scan(false)
	if err != nil || len(segs) == 0 {
		return
	}

	now, clockOK := readClock(s.clockFile)

	s.mu.Lock()
	if s.damaged || !s.policySet {
		s.mu.Unlock()
		return
	}
	gen := s.gen
	reserve := s.reserve
	cams := cloneCameras(s.cameras)
	s.mu.Unlock()

	var newest int64
	for _, seg := range segs {
		if seg.End > newest {
			newest = seg.End
		}
	}
	eff := now
	if clockOK && now > newest+clockClampMs {
		eff = newest + clockClampMs
	}

	sort.Slice(segs, func(i, j int) bool {
		a, b := segs[i], segs[j]
		if a.Start != b.Start {
			return a.Start < b.Start
		}
		if a.Camera != b.Camera {
			return a.Camera < b.Camera
		}
		return a.Length < b.Length
	})

	// Rule 3: age.  Never for held segments; tryDelete enforces that.
	if clockOK {
		for _, seg := range segs {
			p := policyFor(cams, seg.Camera)
			if olderThan(eff, seg.End, satMul1000(p.Max)) {
				if _, abort := s.tryDelete(seg, gen, false, reserve); abort {
					return
				}
			}
		}
	}

	// Rule 2: space.  First pass is past min, second pass is everything
	// else.  Both passes are already in oldest-start-first order.
	var first, rest []segment
	for _, seg := range segs {
		p := policyFor(cams, seg.Camera)
		if clockOK && olderThan(eff, seg.End, satMul1000(p.Min)) {
			first = append(first, seg)
		} else {
			rest = append(rest, seg)
		}
	}

	for pass := 0; pass < 2; pass++ {
		list := first
		if pass == 1 {
			list = rest
		}
		for _, seg := range list {
			free, ok := freeBytes(s.videoDir)
			if !ok {
				return
			}
			if free >= reserve {
				return
			}
			if _, abort := s.tryDelete(seg, gen, true, reserve); abort {
				return
			}
		}
	}
}

// tryDelete re-checks the hold set, the generation and (for space) the free
// space while holding the state lock, then unlinks.  The second return value
// means the cycle must stop because the state changed or space is now enough.
func (s *service) tryDelete(seg segment, gen uint64, space bool, reserve int64) (bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.damaged || !s.policySet || s.gen != gen {
		return false, true
	}
	for _, h := range s.holds {
		if h.Camera == seg.Camera && h.From < seg.End && seg.Start < h.To {
			return false, false
		}
	}
	if space {
		free, ok := freeBytes(s.videoDir)
		if !ok {
			return false, true
		}
		if free >= reserve {
			return false, true
		}
	}
	camDir := filepath.Dir(seg.Path)
	ci, err := os.Lstat(camDir)
	if err != nil || !ci.Mode().IsDir() {
		return false, false
	}
	info, err := os.Lstat(seg.Path)
	if err != nil {
		return false, false
	}
	if !info.Mode().IsRegular() {
		return false, false
	}
	if err := os.Remove(seg.Path); err != nil {
		return false, false
	}
	return true, false
}

// scan finds segments without ever following a link.  Camera directories are
// opened with O_NOFOLLOW and every entry is checked by type; delete-time
// Lstat is the final guard.
func (s *service) scan(withSize bool) ([]segment, error) {
	if s.videoDir == "" {
		return nil, errors.New("video directory is not configured")
	}
	s.scanMu.Lock()
	defer s.scanMu.Unlock()

	entries, err := os.ReadDir(s.videoDir)
	if err != nil {
		return nil, err
	}
	var segs []segment
	for _, e := range entries {
		name := e.Name()
		if !validSlug(name) {
			continue
		}
		t := e.Type()
		if t&os.ModeSymlink != 0 {
			continue
		}
		camPath := filepath.Join(s.videoDir, name)
		if !t.IsDir() {
			if t != 0 {
				continue
			}
			info, err := os.Lstat(camPath)
			if err != nil || !info.Mode().IsDir() {
				continue
			}
		}
		f, err := os.OpenFile(camPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			continue
		}
		info, err := f.Stat()
		if err != nil || !info.IsDir() {
			f.Close()
			continue
		}
		fes, err := f.ReadDir(-1)
		f.Close()
		if err != nil {
			continue
		}
		for _, fe := range fes {
			start, length, ok := parseSegmentName(fe.Name())
			if !ok {
				continue
			}
			ft := fe.Type()
			if ft == 0 {
				// The directory did not report a type; Lstat so that a link
				// or directory with a segment-like name is ignored.
				fi, err := fe.Info()
				if err != nil || !fi.Mode().IsRegular() {
					continue
				}
			} else if ft&os.ModeSymlink != 0 || !ft.IsRegular() {
				continue
			}
			seg := segment{
				Camera: name,
				Start:  start,
				Length: length,
				End:    start + length,
				Path:   filepath.Join(camPath, fe.Name()),
			}
			if withSize {
				fi, err := fe.Info()
				if err != nil || !fi.Mode().IsRegular() {
					continue
				}
				seg.Size = fi.Size()
			}
			segs = append(segs, seg)
		}
	}
	return segs, nil
}

func parseSegmentName(name string) (int64, int64, bool) {
	if !strings.HasSuffix(name, ".mp4") {
		return 0, 0, false
	}
	core := name[:len(name)-4]
	dash := -1
	for i := 0; i < len(core); i++ {
		if core[i] == '-' {
			dash = i
			break
		}
	}
	if dash < 0 {
		return 0, 0, false
	}
	startPart := core[:dash]
	lenPart := core[dash+1:]
	if len(startPart) != 13 {
		return 0, 0, false
	}
	var start int64
	for i := 0; i < 13; i++ {
		c := startPart[i]
		if c < '0' || c > '9' {
			return 0, 0, false
		}
		start = start*10 + int64(c-'0')
	}
	if len(lenPart) < 1 || len(lenPart) > 5 {
		return 0, 0, false
	}
	if lenPart[0] < '1' || lenPart[0] > '9' {
		return 0, 0, false
	}
	var length int64
	for i := 0; i < len(lenPart); i++ {
		c := lenPart[i]
		if c < '0' || c > '9' {
			return 0, 0, false
		}
		length = length*10 + int64(c-'0')
	}
	if length < 1 || length > 60000 {
		return 0, 0, false
	}
	return start, length, true
}

func validSlug(s string) bool {
	if len(s) < 1 || len(s) > 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

func policyFor(cams map[string]cameraPolicy, camera string) cameraPolicy {
	if p, ok := cams[camera]; ok {
		return p
	}
	return cams["*"]
}

func cloneCameras(m map[string]cameraPolicy) map[string]cameraPolicy {
	out := make(map[string]cameraPolicy, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func cloneHolds(m map[string]hold) map[string]hold {
	out := make(map[string]hold, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func satMul1000(v int64) int64 {
	if v > maxInt64/1000 {
		return maxInt64
	}
	return v * 1000
}

// olderThan reports eff-end > ms without overflowing.  Segment ends are
// always positive, so subtracting a smaller positive end from any eff cannot
// wrap.
func olderThan(eff, end, ms int64) bool {
	if eff <= end {
		return false
	}
	return eff-end > ms
}

func readClock(path string) (int64, bool) {
	if path == "" {
		return 0, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	text := strings.TrimSpace(string(b))
	if text == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func freeBytes(dir string) (int64, bool) {
	if dir == "" {
		return 0, false
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, false
	}
	avail := uint64(st.Bavail)
	bsize := int64(st.Bsize)
	if bsize <= 0 || avail > uint64(maxInt64) {
		return maxInt64, true
	}
	if avail > uint64(maxInt64/bsize) {
		return maxInt64, true
	}
	return int64(avail) * bsize, true
}
