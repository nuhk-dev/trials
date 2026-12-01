package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// maxSecForMs keeps seconds*1000 from overflowing int64.
const maxSecForMs = int64(9_000_000_000_000_000)

func secondsToMs(v int64) int64 {
	if v <= 0 {
		return 0
	}
	if v > maxSecForMs {
		return maxSecForMs * 1000
	}
	return v * 1000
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

// parseSegmentName accepts exactly <13 digits>-<1..5 digits>.mp4 with a
// length in [1,60000] and no leading zero on the length.
func parseSegmentName(name string) (int64, int64, bool) {
	if !strings.HasSuffix(name, ".mp4") {
		return 0, 0, false
	}
	base := name[:len(name)-4]
	if len(base) < 15 || len(base) > 19 {
		return 0, 0, false
	}
	if base[13] != '-' {
		return 0, 0, false
	}
	for i := 0; i < 13; i++ {
		if base[i] < '0' || base[i] > '9' {
			return 0, 0, false
		}
	}
	lenStr := base[14:]
	if len(lenStr) < 1 || len(lenStr) > 5 || lenStr[0] == '0' {
		return 0, 0, false
	}
	var length int64
	for i := 0; i < len(lenStr); i++ {
		c := lenStr[i]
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

// readDirEntries reads a directory without sorting it; order is irrelevant.
func readDirEntries(dir string) []os.DirEntry {
	f, err := os.Open(dir)
	if err != nil {
		return nil
	}
	entries, err := f.ReadDir(-1)
	f.Close()
	if err != nil && len(entries) == 0 {
		return nil
	}
	return entries
}

// scanVideo lists real segments: one level below VIDEO_DIR, camera names
// matching the pattern, regular files only, never following links.
func scanVideo(dir string) []seg {
	entries := readDirEntries(dir)
	var out []seg
	for _, e := range entries {
		cam := e.Name()
		if !validName(cam) {
			continue
		}
		camPath := filepath.Join(dir, cam)
		ci, err := os.Lstat(camPath)
		if err != nil || !ci.IsDir() || ci.Mode()&os.ModeSymlink != 0 {
			continue
		}
		files := readDirEntries(camPath)
		for _, f := range files {
			if f.IsDir() || f.Type()&os.ModeSymlink != 0 {
				continue
			}
			start, length, ok := parseSegmentName(f.Name())
			if !ok {
				continue
			}
			fi, err := f.Info()
			if err != nil || !fi.Mode().IsRegular() {
				continue
			}
			out = append(out, seg{
				camera: cam,
				start:  start,
				length: length,
				size:   fi.Size(),
			})
		}
	}
	return out
}

func segmentPath(dir string, sg *seg) string {
	return filepath.Join(dir, sg.camera, fmt.Sprintf("%013d-%d.mp4", sg.start, sg.length))
}

// freeSpace reports bytes an ordinary user can still write.
func freeSpace(dir string) (uint64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, false
	}
	return uint64(st.Bavail) * uint64(st.Bsize), true
}

// readClock reads the whole file as a base-10 integer. Whitespace around the
// number is tolerated; anything else makes the clock unreadable.
func readClock(path string) (int64, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	data, err := io.ReadAll(io.LimitReader(f, 65))
	f.Close()
	if err != nil || len(data) > 64 {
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
