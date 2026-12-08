package main

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// segment is one valid video file, parsed from its path.
type segment struct {
	camera string
	start  int64
	length int64
	end    int64
	size   int64
	path   string
}

// camRule is a per-camera {min, max} in seconds.
type camRule struct {
	Min int64
	Max int64
}

// rule returns the policy rule for a camera, falling back to the "*" entry.
func (p *persistedPolicy) rule(camera string) camRule {
	if r, ok := p.Cameras[camera]; ok {
		return r
	}
	return p.Cameras["*"]
}

// readClock reads $CLOCK_FILE (Unix milliseconds) every time. Anything that is
// not a whole number counts as unreadable.
func readClock(path string) (int64, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	s := strings.TrimSpace(string(data))
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// capNow never lets the time be later than 10 minutes after the newest segment.
func capNow(clock int64, seg []segment) int64 {
	newest := int64(0)
	for i := range seg {
		if seg[i].end > newest {
			newest = seg[i].end
		}
	}
	c := newest + 600000
	if clock > c {
		return c
	}
	return clock
}

func held(sg *segment, holds map[string]*hold) bool {
	for _, h := range holds {
		if sg.start < h.To && h.From < sg.end {
			return true
		}
	}
	return false
}

func parseSegment(base string) (segment, bool) {
	if !strings.HasSuffix(base, ".mp4") {
		return segment{}, false
	}
	s := base[:len(base)-4]
	i := strings.IndexByte(s, '-')
	if i <= 0 || i >= len(s)-1 {
		return segment{}, false
	}
	startStr := s[:i]
	lenStr := s[i+1:]
	if len(startStr) != 13 || !isDigits(startStr) {
		return segment{}, false
	}
	if len(lenStr) < 1 || len(lenStr) > 5 || lenStr[0] == '0' || !isDigits(lenStr) {
		return segment{}, false
	}
	length, _ := strconv.ParseInt(lenStr, 10, 64)
	if length < 1 || length > 60000 {
		return segment{}, false
	}
	start, _ := strconv.ParseInt(startStr, 10, 64)
	return segment{start: start, length: length, end: start + length}, true
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// scan walks the video directory once, returning every valid segment (sorted by
// oldest start first) and the free space on the video disk. Anything that is not
// a segment, or that is reached through a link, is skipped and never deleted.
func (s *server) scan() ([]segment, int64) {
	var seg []segment
	rootEntries, err := os.ReadDir(s.videoDir)
	if err == nil {
		for _, d := range rootEntries {
			name := d.Name()
			if !d.IsDir() || !cameraOK(name) {
				continue
			}
			camPath := filepath.Join(s.videoDir, name)
			fi, err := os.Lstat(camPath)
			if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				continue
			}
			files, err := os.ReadDir(camPath)
			if err != nil {
				continue
			}
			for _, f := range files {
				fn := f.Name()
				sg, ok := parseSegment(fn)
				if !ok {
					continue
				}
				fi2, err := os.Lstat(filepath.Join(camPath, fn))
				if err != nil {
					continue
				}
				mode := fi2.Mode()
				if mode&os.ModeSymlink != 0 || !mode.IsRegular() {
					continue
				}
				sg.camera = name
				sg.path = filepath.Join(camPath, fn)
				sg.size = fi2.Size()
				seg = append(seg, sg)
			}
		}
	}
	sort.Slice(seg, func(i, j int) bool { return seg[i].start < seg[j].start })
	free := int64(0)
	if s.freeFn != nil {
		free = s.freeFn()
	}
	return seg, free
}

func cameraOK(name string) bool {
	if len(name) < 1 || len(name) > 40 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

// vfsFree returns the bytes an ordinary user can still write to dir.
func vfsFree(dir string) int64 {
	return freeBytes(dir)
}

// runDeletion applies the space (rule 2) and age (rule 3) policies, never
// touching a segment that overlaps a hold.
func (s *server) runDeletion(seg []segment, free int64, pol *persistedPolicy, holds map[string]*hold) {
	clockMs, clockOk := readClock(s.clockFile)
	var now int64
	if clockOk {
		now = capNow(clockMs, seg)
	}
	del := make([]bool, len(seg))

	// Rule 3: age.
	if clockOk {
		for i := range seg {
			sg := &seg[i]
			if del[i] || held(sg, holds) {
				continue
			}
			if now-sg.end > pol.rule(sg.camera).Max*1000 {
				os.Remove(sg.path)
				del[i] = true
				free += sg.size
			}
		}
	}

	// Rule 2: space, oldest first, min-eligible then the rest.
	if free < pol.Reserve {
		for i := range seg {
			if free >= pol.Reserve {
				break
			}
			sg := &seg[i]
			if del[i] || held(sg, holds) || !clockOk {
				continue
			}
			if now-sg.end > pol.rule(sg.camera).Min*1000 {
				os.Remove(sg.path)
				del[i] = true
				free += sg.size
			}
		}
		if free < pol.Reserve {
			for i := range seg {
				if free >= pol.Reserve {
					break
				}
				sg := &seg[i]
				if del[i] || held(sg, holds) {
					continue
				}
				os.Remove(sg.path)
				del[i] = true
				free += sg.size
			}
		}
	}
}

func countHeld(seg []segment, holds map[string]*hold) int {
	n := 0
	for i := range seg {
		if held(&seg[i], holds) {
			n++
		}
	}
	return n
}
