package main

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func (s *Service) scanLoop() {
	for {
		if segs, err := scanSegments(s.videoDir); err == nil {
			s.snap.Store(s.buildSnapshot(segs))
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// scanSegments walks one level of camera directories. Symlinks are never
// followed and only direct regular files with a valid segment name count.
func scanSegments(videoDir string) ([]Segment, error) {
	entries, err := os.ReadDir(videoDir)
	if err != nil {
		return nil, err
	}
	segs := make([]Segment, 0, 1024)
	for _, ce := range entries {
		name := ce.Name()
		if !cameraRe.MatchString(name) {
			continue
		}
		camPath := filepath.Join(videoDir, name)
		ci, err := os.Lstat(camPath)
		if err != nil || !ci.IsDir() || ci.Mode()&os.ModeSymlink != 0 {
			continue
		}
		files, err := os.ReadDir(camPath)
		if err != nil {
			continue
		}
		for _, fe := range files {
			start, length, ok := parseSegmentName(fe.Name())
			if !ok {
				continue
			}
			// Info is Lstat-like: a symlink reports itself, not its target.
			info, err := fe.Info()
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			segs = append(segs, Segment{
				Camera: name,
				Start:  start,
				Length: length,
				Size:   info.Size(),
			})
		}
	}
	sort.Slice(segs, func(i, j int) bool {
		if segs[i].Start != segs[j].Start {
			return segs[i].Start < segs[j].Start
		}
		if segs[i].Camera != segs[j].Camera {
			return segs[i].Camera < segs[j].Camera
		}
		return segs[i].Length < segs[j].Length
	})
	return segs, nil
}

// parseSegmentName accepts exactly <13 digits>-<1..60000 without leading
// zero>.mp4.
func parseSegmentName(name string) (int64, int64, bool) {
	const suffix = ".mp4"
	if !strings.HasSuffix(name, suffix) {
		return 0, 0, false
	}
	base := name[:len(name)-len(suffix)]
	if len(base) < 15 {
		return 0, 0, false
	}
	if base[13] != '-' {
		return 0, 0, false
	}
	for i := 0; i < 13; i++ {
		c := base[i]
		if c < '0' || c > '9' {
			return 0, 0, false
		}
	}
	ls := base[14:]
	if len(ls) == 0 || len(ls) > 5 || ls[0] == '0' {
		return 0, 0, false
	}
	var length int64
	for i := 0; i < len(ls); i++ {
		c := ls[i]
		if c < '0' || c > '9' {
			return 0, 0, false
		}
		length = length*10 + int64(c-'0')
	}
	if length < 1 || length > 60000 {
		return 0, 0, false
	}
	var start int64
	for i := 0; i < 13; i++ {
		start = start*10 + int64(base[i]-'0')
	}
	return start, length, true
}

func (s *Service) buildSnapshot(segs []Segment) *Snapshot {
	s.mu.Lock()
	hs := s.holds // copy-on-write map, safe after unlock
	s.mu.Unlock()

	var bytes int64
	held := 0
	for i := range segs {
		bytes += segs[i].Size
		if holdsOverlap(hs, segs[i]) {
			held++
		}
	}
	return &Snapshot{Segments: segs, Count: len(segs), Bytes: bytes, Held: held}
}

func holdsOverlap(hs map[string]Hold, seg Segment) bool {
	for _, h := range hs {
		if h.Camera == seg.Camera && seg.Start < h.To && h.From < seg.End() {
			return true
		}
	}
	return false
}
