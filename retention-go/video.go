package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
)

// scan lists every segment: regular files named <13 digits>-<1..60000>.mp4
// directly inside a real directory named [a-z0-9-]{1,40} under VIDEO_DIR.
// Links, directories, odd names and anything deeper are never touched.
// Only the loop goroutine calls scan, so the intern map needs no lock.
func (s *Server) scan() []seg {
	entries, err := os.ReadDir(s.cfg.VideoDir)
	if err != nil {
		return nil
	}
	segs := make([]seg, 0, 64)
	for _, e := range entries {
		if !e.IsDir() { // DirEntry type is from lstat: a link is not a dir
			continue
		}
		camName := e.Name()
		if !nameRe.MatchString(camName) {
			continue
		}
		camDir := filepath.Join(s.cfg.VideoDir, camName)
		cam := s.interned(camName)
		fes, err := os.ReadDir(camDir)
		if err != nil {
			continue
		}
		for _, fe := range fes {
			if fe.Type()&fs.ModeSymlink != 0 || !fe.Type().IsRegular() {
				continue
			}
			m := segNameRe.FindStringSubmatch(fe.Name())
			if m == nil {
				continue
			}
			start, err1 := strconv.ParseInt(m[1], 10, 64)
			length, err2 := strconv.ParseInt(m[2], 10, 64)
			if err1 != nil || err2 != nil || length < 1 || length > 60000 {
				continue
			}
			info, err := fe.Info()
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			segs = append(segs, seg{
				Camera: cam,
				Start:  start,
				Length: length,
				Size:   info.Size(),
				Path:   filepath.Join(camDir, fe.Name()),
			})
		}
	}
	return segs
}

// interned keeps one string per camera name so 60,000 segments share it.
func (s *Server) interned(name string) string {
	if v, ok := s.intern[name]; ok {
		return v
	}
	s.intern[name] = name
	return name
}
