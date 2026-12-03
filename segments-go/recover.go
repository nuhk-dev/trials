package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// listTemps finds every leftover temp file in $VIDEO_DIR/<camera>/.
func listTemps(videoDir string) []string {
	var out []string
	cams, err := os.ReadDir(videoDir)
	if err != nil {
		return nil
	}
	for _, c := range cams {
		if !c.IsDir() {
			continue
		}
		dir := filepath.Join(videoDir, c.Name())
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), ".") && !e.IsDir() {
				out = append(out, filepath.Join(dir, e.Name()))
			}
		}
	}
	return out
}

func recoverAll(paths []string) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, p := range paths {
		wg.Add(1)
		sem <- struct{}{}
		go func(p string) {
			defer wg.Done()
			defer func() { <-sem }()
			recoverFile(p)
		}(p)
	}
	wg.Wait()
}

// parseTmpName reads <start> from ".<start>-<token>.tmp".
func parseTmpName(name string) (uint64, bool) {
	if !strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".tmp") {
		return 0, false
	}
	rest := name[1:]
	i := strings.IndexByte(rest, '-')
	if i <= 0 {
		return 0, false
	}
	v, err := strconv.ParseUint(rest[:i], 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// recoverFile keeps the complete, valid fragments of a temp file and gives it
// its segment name; anything that is not a usable segment is removed.
func recoverFile(path string) {
	dir := filepath.Dir(path)
	start, ok := parseTmpName(filepath.Base(path))
	if !ok {
		os.Remove(path)
		syncDir(dir)
		return
	}
	seq, dec, good, err := scanSegment(path)
	if err != nil {
		return
	}
	if seq == 0 {
		os.Remove(path)
		syncDir(dir)
		return
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return
	}
	if err := f.Truncate(good); err != nil {
		f.Close()
		return
	}
	err = f.Sync()
	f.Close()
	if err != nil {
		return
	}
	final := filepath.Join(dir, fmt.Sprintf("%013d-%d.mp4", start, dec/90))
	publish(path, final, dir)
}

// scanSegment walks ftyp, moov and then fragments exactly as this program
// writes them, stopping at the first one that is incomplete or inconsistent.
func scanSegment(path string) (seq uint32, dec uint64, good int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, 0, err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 1<<20)
	var off int64
	var hdr [8]byte
	readHdr := func() (uint32, string, bool) {
		if _, e := io.ReadFull(r, hdr[:]); e != nil {
			return 0, "", false
		}
		off += 8
		return be32(hdr[:]), string(hdr[4:8]), true
	}
	skip := func(n int64) bool {
		d, e := r.Discard(int(n))
		off += int64(d)
		return e == nil
	}

	sz, typ, ok := readHdr()
	if !ok || typ != "ftyp" || sz < 8 || sz > 4096 || !skip(int64(sz)-8) {
		return 0, 0, 0, nil
	}
	sz, typ, ok = readHdr()
	if !ok || typ != "moov" || sz < 8 || sz > 1<<20 || !skip(int64(sz)-8) {
		return 0, 0, 0, nil
	}
	good = off

	var buf []byte
	for {
		sz, typ, ok := readHdr()
		if !ok || typ != "moof" || sz < 100 || (sz-88)%12 != 0 || sz > 1<<24 {
			return seq, dec, good, nil
		}
		body := make([]byte, sz-8)
		if _, e := io.ReadFull(r, body); e != nil {
			return seq, dec, good, nil
		}
		off += int64(len(body))
		n := (sz - 88) / 12
		if !checkMoof(body, sz, n, seq+1, dec) {
			return seq, dec, good, nil
		}
		var total, durs uint64
		for i := uint32(0); i < n; i++ {
			e := body[80+12*i:]
			d, s, fl := be32(e), be32(e[4:]), be32(e[8:])
			if d == 0 || s == 0 || s > maxBody {
				return seq, dec, good, nil
			}
			if fl != keyFlags && fl != nonKeyFlags {
				return seq, dec, good, nil
			}
			if seq == 0 && i == 0 && fl != keyFlags {
				return seq, dec, good, nil
			}
			total += uint64(s)
			durs += uint64(d)
		}
		if total+8 > 0xFFFFFFFF {
			return seq, dec, good, nil
		}
		msz, mtyp, ok := readHdr()
		if !ok || mtyp != "mdat" || uint64(msz) != total+8 {
			return seq, dec, good, nil
		}
		for i := uint32(0); i < n; i++ {
			s := int(be32(body[80+12*i+4:]))
			if cap(buf) < s {
				buf = make([]byte, s)
			}
			buf = buf[:s]
			if _, e := io.ReadFull(r, buf); e != nil {
				return seq, dec, good, nil
			}
			off += int64(s)
			if !validAU(buf) {
				return seq, dec, good, nil
			}
		}
		seq++
		dec += durs
		good = off
	}
}

func checkMoof(b []byte, sz, n, wantSeq uint32, dec uint64) bool {
	if uint32(len(b)) != 80+12*n {
		return false
	}
	return be32(b[0:]) == 16 && string(b[4:8]) == "mfhd" && be32(b[8:]) == 0 && be32(b[12:]) == wantSeq &&
		be32(b[16:]) == sz-24 && string(b[20:24]) == "traf" &&
		be32(b[24:]) == 16 && string(b[28:32]) == "tfhd" && be32(b[32:]) == 0x00020000 && be32(b[36:]) == 1 &&
		be32(b[40:]) == 20 && string(b[44:48]) == "tfdt" && be32(b[48:]) == 0x01000000 && be64(b[52:]) == dec &&
		be32(b[60:]) == 20+12*n && string(b[64:68]) == "trun" && be32(b[68:]) == 0x00000701 &&
		be32(b[72:]) == n && be32(b[76:]) == sz+8
}
