package main

import (
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

type seg struct {
	cam    string
	start  int64
	length int64
	size   int64
	phase  int8
}

func (g *seg) end() int64 { return g.start + g.length }

func (g *seg) name() string {
	s := strconv.FormatInt(g.start, 10)
	for len(s) < 13 {
		s = "0" + s
	}
	return s + "-" + strconv.FormatInt(g.length, 10) + ".mp4"
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// parseSegName accepts exactly <13 digits>-<1..60000, no leading zero>.mp4.
func parseSegName(name string) (start, length int64, ok bool) {
	const ext = ".mp4"
	if len(name) < 13+1+1+len(ext) || name[len(name)-len(ext):] != ext {
		return 0, 0, false
	}
	base := name[:len(name)-len(ext)]
	if base[13] != '-' {
		return 0, 0, false
	}
	for i := 0; i < 13; i++ {
		if !isDigit(base[i]) {
			return 0, 0, false
		}
	}
	ls := base[14:]
	if len(ls) < 1 || len(ls) > 5 || ls[0] == '0' {
		return 0, 0, false
	}
	for i := 0; i < len(ls); i++ {
		if !isDigit(ls[i]) {
			return 0, 0, false
		}
	}
	st, err := strconv.ParseInt(base[:13], 10, 64)
	if err != nil {
		return 0, 0, false
	}
	ln, err := strconv.ParseInt(ls, 10, 64)
	if err != nil || ln < 1 || ln > 60000 {
		return 0, 0, false
	}
	return st, ln, true
}

// scanSegments lists every segment. newestEnd is the end of the segment with
// the latest start; found reports whether there was any segment at all.
func scanSegments(videoDir string, withSize bool) (segs []seg, newestEnd int64, found bool) {
	root, err := os.Open(videoDir)
	if err != nil {
		return nil, 0, false
	}
	var cams []string
	for {
		ents, err := root.ReadDir(256)
		for _, e := range ents {
			if validName(e.Name()) && e.Type().IsDir() {
				cams = append(cams, e.Name())
			}
		}
		if err != nil || len(ents) == 0 {
			break
		}
	}
	root.Close()

	newestStart := int64(-1)
	for _, cam := range cams {
		d, err := os.OpenFile(filepath.Join(videoDir, cam), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			continue
		}
		if fi, err := d.Stat(); err != nil || !fi.IsDir() {
			d.Close()
			continue
		}
		for {
			ents, err := d.ReadDir(1024)
			for _, e := range ents {
				if !e.Type().IsRegular() {
					continue
				}
				st, ln, ok := parseSegName(e.Name())
				if !ok {
					continue
				}
				var size int64
				if withSize {
					info, err := e.Info()
					if err != nil || !info.Mode().IsRegular() {
						continue
					}
					size = info.Size()
				}
				segs = append(segs, seg{cam: cam, start: st, length: ln, size: size})
				if st > newestStart || (st == newestStart && st+ln > newestEnd) {
					newestStart = st
					newestEnd = st + ln
				}
			}
			if err != nil || len(ents) == 0 {
				break
			}
		}
		d.Close()
	}
	return segs, newestEnd, newestStart >= 0
}
