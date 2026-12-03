package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	retryMu   sync.Mutex
	retryList []string
)

func queueRetry(p string) {
	retryMu.Lock()
	retryList = append(retryList, p)
	retryMu.Unlock()
}

// scanTemp lists leftover hidden files in camera directories (from a kill or
// power cut). It runs before the listener starts, so it never sees new files.
func scanTemp(root string) []string {
	var out []string
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		sub := filepath.Join(root, e.Name())
		files, err := os.ReadDir(sub)
		if err != nil {
			continue
		}
		for _, f := range files {
			if strings.HasPrefix(f.Name(), ".") && f.Type().IsRegular() {
				out = append(out, filepath.Join(sub, f.Name()))
			}
		}
	}
	return out
}

func recoveryLoop(initial []string) {
	for _, p := range initial {
		if !recoverFile(p) {
			queueRetry(p)
		}
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for range t.C {
		retryMu.Lock()
		list := retryList
		retryList = nil
		retryMu.Unlock()
		for _, p := range list {
			if !recoverFile(p) {
				queueRetry(p)
			}
		}
	}
}

// recoverFile keeps the valid prefix of a temporary segment file and
// publishes it, or deletes it if nothing in it is usable. It returns false
// if it should be tried again later.
func recoverFile(path string) (done bool) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("recover %s: panic %v", path, r)
			done = false
		}
	}()
	dir := filepath.Dir(path)
	start, ok := parseTmpName(filepath.Base(path))
	if !ok {
		os.Remove(path)
		_ = syncDir(dir)
		return true
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return false
	}
	good, endRel, frags := scanSegment(f, st.Size())
	if frags == 0 {
		f.Close()
		os.Remove(path)
		_ = syncDir(dir)
		return true
	}
	if st.Size() > good {
		if err := f.Truncate(good); err != nil {
			f.Close()
			return false
		}
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return false
	}
	f.Close()
	if err := publish(path, filepath.Join(dir, segName(start, endRel))); err != nil {
		log.Printf("recover publish %s: %v", path, err)
		return false
	}
	return true
}

func readAt(f *os.File, off int64, n int64) ([]byte, bool) {
	b := make([]byte, n)
	if _, err := f.ReadAt(b, off); err != nil {
		return nil, false
	}
	return b, true
}

// scanSegment validates the header and fragments of a file written by
// segWriter, returning the length of the valid prefix, its end time relative
// to the first PTS and the number of complete fragments.
func scanSegment(f *os.File, fsize int64) (good int64, endRel uint64, frags int) {
	be := binary.BigEndian
	ft := ftypBox()
	b, ok := readAt(f, 0, int64(len(ft)))
	if !ok || !bytes.Equal(b, ft) {
		return 0, 0, 0
	}
	off := int64(len(ft))
	h, ok := readAt(f, off, 8)
	if !ok || string(h[4:8]) != "moov" {
		return 0, 0, 0
	}
	msz := int64(be.Uint32(h))
	if msz < 8 || msz > 1<<20 || off+msz > fsize {
		return 0, 0, 0
	}
	moov, ok := readAt(f, off, msz)
	if !ok {
		return 0, 0, 0
	}
	mc, ok := children(moov[8:])
	if !ok || len(mc) != 3 || mc[0].typ != "mvhd" || mc[1].typ != "trak" || mc[2].typ != "mvex" {
		return 0, 0, 0
	}
	off += msz
	good = off
	seq := uint32(1)
	var data []byte
	for {
		if off+8 > fsize {
			break
		}
		h, ok := readAt(f, off, 8)
		if !ok || string(h[4:8]) != "moof" {
			break
		}
		fsz := int64(be.Uint32(h))
		if fsz < 16 || fsz > 1<<20 || off+fsz+8 > fsize {
			break
		}
		moof, ok := readAt(f, off, fsz)
		if !ok {
			break
		}
		fi, ok := parseMoof(moof)
		if !ok || fi.seq != seq || fi.tfdt != endRel || int64(fi.dataOffset) != fsz+8 {
			break
		}
		if seq == 1 && fi.samples[0].flags != keyFlags {
			break
		}
		var total, durs uint64
		bad := false
		for _, s := range fi.samples {
			if s.size > maxBody {
				bad = true
			}
			total += uint64(s.size)
			durs += uint64(s.dur)
		}
		if bad {
			break
		}
		mh, ok := readAt(f, off+fsz, 8)
		if !ok || string(mh[4:8]) != "mdat" || uint64(be.Uint32(mh)) != 8+total {
			break
		}
		dataStart := off + fsz + 8
		if dataStart+int64(total) > fsize {
			break
		}
		if uint64(cap(data)) < total {
			data = make([]byte, total)
		}
		data = data[:total]
		if _, err := f.ReadAt(data, dataStart); err != nil {
			break
		}
		p := data
		for _, s := range fi.samples {
			if !validNALs(p[:s.size]) {
				bad = true
				break
			}
			p = p[s.size:]
		}
		if bad {
			break
		}
		endRel = fi.tfdt + durs
		off = dataStart + int64(total)
		good = off
		seq++
		frags++
	}
	return good, endRel, frags
}
