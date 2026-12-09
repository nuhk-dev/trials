package main

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Temp names look like ".s<start>-<n>" so recovery can rebuild the final
// name from the file content plus the start time in the name.
var tmpRe = regexp.MustCompile(`^\.s(\d+)-\d+$`)

// recoverAll finishes any interrupted segment: a temp file holding complete
// fragments gets its final name (its torn tail, if any, is cut off), one
// with no complete fragment is removed. It runs right after the listener is
// bound and before any connection is processed.
func (s *server) recoverAll() {
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		log.Printf("recover: %v", err)
		return
	}
	for _, e := range ents {
		if !e.IsDir() {
			if strings.HasPrefix(e.Name(), ".") {
				os.Remove(filepath.Join(s.dir, e.Name()))
			}
			continue
		}
		if !camRe.MatchString(e.Name()) {
			continue
		}
		dpath := filepath.Join(s.dir, e.Name())
		files, err := os.ReadDir(dpath)
		if err != nil {
			continue
		}
		for _, f := range files {
			if !f.Type().IsRegular() || !strings.HasPrefix(f.Name(), ".") {
				continue
			}
			recoverTemp(dpath, f.Name())
		}
		if left, err := os.ReadDir(dpath); err == nil && len(left) == 0 {
			os.Remove(dpath)
		}
	}
}

func recoverTemp(dir, name string) {
	path := filepath.Join(dir, name)
	m := tmpRe.FindStringSubmatch(name)
	start := uint64(0)
	ok := false
	if m != nil {
		if v, err := strconv.ParseUint(m[1], 10, 64); err == nil {
			start, ok = v, true
		}
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return
	}
	count, last, second, good := scanSegment(bufio.NewReader(f), fi.Size())
	log.Printf("recover %s: count=%d last=%d second=%d good=%d size=%d", name, count, last, second, good, fi.Size())
	if count == 0 || !ok {
		f.Close()
		os.Remove(path)
		return
	}
	if good < fi.Size() {
		if err := f.Truncate(good); err != nil {
			f.Close()
			os.Remove(path)
			return
		}
		f.Sync()
	}
	f.Close()
	length := lengthFor(count, uint64(last), uint64(second))
	target := filepath.Join(dir, fmt.Sprintf("%013d-%d.mp4", start, length))
	if err := os.Rename(path, target); err != nil {
		log.Printf("recover rename %s: %v", target, err)
		os.Remove(path)
		return
	}
	syncDir(dir)
}
