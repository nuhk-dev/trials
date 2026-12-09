package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

type segment struct {
	camera string
	name   string
	start  int64
	length int64
	end    int64
}

var segNameRe = regexp.MustCompile(`^([0-9]{13})-([0-9]{1,5})\.mp4$`)

// parseSegment reports whether camera/name is exactly a segment path.
// Anything else (other names, temp files, links, directories, deeper paths)
// is not a segment.
func parseSegment(camera, name string) (segment, bool) {
	if !cameraNameRe.MatchString(camera) {
		return segment{}, false
	}
	m := segNameRe.FindStringSubmatch(name)
	if m == nil {
		return segment{}, false
	}
	ls := m[2]
	if len(ls) > 1 && ls[0] == '0' {
		return segment{}, false
	}
	start, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return segment{}, false
	}
	length, err := strconv.ParseInt(ls, 10, 64)
	if err != nil || length < 1 || length > 60000 {
		return segment{}, false
	}
	return segment{camera: camera, name: name, start: start, length: length, end: start + length}, true
}

// regularOnly reports whether a directory entry is a regular file, never
// following links.
func regularOnly(e os.DirEntry) bool {
	t := e.Type()
	if t == 0 {
		fi, err := e.Info()
		if err != nil {
			return false
		}
		t = fi.Mode().Type()
	}
	return t == 0
}

// scanSegments lists all segments. Camera directories must be real
// directories; only regular files with a valid segment name count.
func scanSegments(videoDir string) ([]segment, error) {
	cams, err := os.ReadDir(videoDir)
	if err != nil {
		return nil, err
	}
	var segs []segment
	for _, c := range cams {
		if !c.IsDir() {
			continue
		}
		entries, err := os.ReadDir(filepath.Join(videoDir, c.Name()))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !regularOnly(e) {
				continue
			}
			if seg, ok := parseSegment(c.Name(), e.Name()); ok {
				segs = append(segs, seg)
			}
		}
	}
	return segs, nil
}

// scanStatus counts segments, sums their real sizes and counts held ones.
func scanStatus(videoDir string, holds map[string][]Hold) (segs, bytes, held int64) {
	list, err := scanSegments(videoDir)
	if err != nil {
		return 0, 0, 0
	}
	for _, s := range list {
		segs++
		fi, err := os.Lstat(filepath.Join(videoDir, s.camera, s.name))
		if err == nil && fi.Mode().IsRegular() {
			bytes += fi.Size()
		}
		if overlapsHold(holds[s.camera], s) {
			held++
		}
	}
	return segs, bytes, held
}

func overlapsHold(hs []Hold, s segment) bool {
	for _, h := range hs {
		if s.start < h.To && h.From < s.end {
			return true
		}
	}
	return false
}

// deleteSegment removes a segment file, re-checking it is still a regular
// file. It returns false on any failure; a failure never stops other
// deletions.
func deleteSegment(videoDir string, s segment) bool {
	fi, err := os.Lstat(filepath.Join(videoDir, s.camera, s.name))
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	return os.Remove(filepath.Join(videoDir, s.camera, s.name)) == nil
}

// diskFree returns bytes an unprivileged user can still write on the
// filesystem holding dir.
func diskFree(dir string) (int64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, false
	}
	return int64(st.Bavail) * int64(st.Frsize), true
}

// readClockMs reads the current Unix time from the clock file. ok=false if
// it cannot be read as a whole number.
func readClockMs(path string) (int64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(t, 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}
