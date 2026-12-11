package main

import (
	"bufio"
	"encoding/binary"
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
	count, last, second, lastDurOff, good := scanSegment(bufio.NewReader(f), fi.Size())
	log.Printf("recover %s: count=%d last=%d second=%d good=%d size=%d", name, count, last, second, good, fi.Size())
	if count == 0 || !ok {
		f.Close()
		os.Remove(path)
		return
	}
	// An interrupted segment ends at the last frame it could commit; the
	// frame after it never made it to disk, so that last frame's duration
	// falls back to the frame before it (or 3600 if it is alone). While
	// running it was written as the gap to the now-lost next frame.
	want := uint64(defaultDur)
	if count > 1 {
		want = uint64(last - second)
	}
	if lastDurOff >= 0 {
		var cur [4]byte
		if _, err := f.ReadAt(cur[:], lastDurOff); err != nil {
			f.Close()
			os.Remove(path)
			return
		}
		if binary.BigEndian.Uint32(cur[:]) != uint32(want) {
			log.Printf("recover %s: patch last duration at %d: %d -> %d", name, lastDurOff, binary.BigEndian.Uint32(cur[:]), want)
			var nb [4]byte
			binary.BigEndian.PutUint32(nb[:], uint32(want))
			if _, err := f.WriteAt(nb[:], lastDurOff); err != nil {
				f.Close()
				os.Remove(path)
				return
			}
		}
	}
	if good < fi.Size() {
		if err := f.Truncate(good); err != nil {
			f.Close()
			os.Remove(path)
			return
		}
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return
	}
	f.Close()
	length := lengthFor(count, uint64(last), uint64(second))
	target := filepath.Join(dir, fmt.Sprintf("%013d-%d.mp4", start, length))
	if err := os.Rename(path, target); err != nil {
		// Keep the temp: its frames stay recoverable and the next startup
		// will name it once the directory has room again.
		log.Printf("recover rename %s: %v", target, err)
		return
	}
	syncDir(dir)
}
