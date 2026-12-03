package main

import (
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

type seg struct {
	start  int64
	size   int64
	length int32
	cam    int32
}

func (g *seg) end() int64 { return g.start + int64(g.length) }

// snapshot is immutable once published.
type snapshot struct {
	taken  time.Time // when the scan started (monotonic)
	cams   []string
	segs   []seg // oldest start first
	bytes  int64
	maxEnd int64
}

func validName(s string) bool {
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

func isDigits(s string) bool {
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

// parseSegName accepts exactly <13 digits>-<1..60000, no leading zero>.mp4
func parseSegName(name string) (int64, int32, bool) {
	if !strings.HasSuffix(name, ".mp4") {
		return 0, 0, false
	}
	core := name[:len(name)-4]
	if len(core) < 15 || core[13] != '-' {
		return 0, 0, false
	}
	sp, lp := core[:13], core[14:]
	if !isDigits(sp) || !isDigits(lp) || len(lp) > 5 || lp[0] == '0' {
		return 0, 0, false
	}
	st, err := strconv.ParseInt(sp, 10, 64)
	if err != nil {
		return 0, 0, false
	}
	ln, err := strconv.Atoi(lp)
	if err != nil || ln < 1 || ln > 60000 {
		return 0, 0, false
	}
	return st, int32(ln), true
}

func segName(start int64, length int32) string {
	s := strconv.FormatInt(start, 10)
	for len(s) < 13 {
		s = "0" + s
	}
	return s + "-" + strconv.Itoa(int(length)) + ".mp4"
}

func scanVideo(dir string) *snapshot {
	snap := &snapshot{taken: time.Now()}
	d, err := os.Open(dir)
	if err != nil {
		return snap
	}
	entries, _ := d.ReadDir(-1)
	d.Close()
	for _, e := range entries {
		name := e.Name()
		if !validName(name) || !e.IsDir() {
			continue
		}
		idx := int32(len(snap.cams))
		snap.cams = append(snap.cams, name)
		scanCamera(filepath.Join(dir, name), idx, snap)
	}
	cams := snap.cams
	slices.SortFunc(snap.segs, func(a, b seg) int {
		if c := cmp.Compare(a.start, b.start); c != 0 {
			return c
		}
		if c := strings.Compare(cams[a.cam], cams[b.cam]); c != 0 {
			return c
		}
		return cmp.Compare(a.length, b.length)
	})
	return snap
}

func scanCamera(path string, idx int32, snap *snapshot) {
	// Refuse a camera that is a link (checked without following it).
	if fi, err := os.Lstat(path); err != nil || !fi.IsDir() {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	for {
		ents, err := f.ReadDir(1024)
		for _, e := range ents {
			if !e.Type().IsRegular() {
				continue
			}
			st, ln, ok := parseSegName(e.Name())
			if !ok {
				continue
			}
			info, ierr := e.Info()
			if ierr != nil || !info.Mode().IsRegular() {
				continue
			}
			g := seg{start: st, length: ln, cam: idx, size: info.Size()}
			snap.segs = append(snap.segs, g)
			snap.bytes += g.size
			if end := g.end(); end > snap.maxEnd {
				snap.maxEnd = end
			}
		}
		if err != nil || len(ents) == 0 {
			return
		}
	}
}

func (s *Server) scanLoop() {
	first := true
	for {
		s.snap.Store(scanVideo(s.videoDir))
		if first {
			first = false
			if s.scanned != nil {
				close(s.scanned)
			}
		}
		time.Sleep(700 * time.Millisecond)
	}
}
