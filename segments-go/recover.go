package main

import (
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var recoverCh = make(chan string, 4096)

func queueRecover(p string) {
	select {
	case recoverCh <- p:
	default:
	}
}

// recoverLoop finishes temporary files left by a previous run (initial) and
// any that a writer could not finish; failures are retried every second.
func recoverLoop(initial []string) {
	for _, p := range initial {
		go func(p string) {
			if recoverFile(p) != nil {
				queueRecover(p)
			}
		}(p)
	}
	var pending []string
	for {
		if len(pending) == 0 {
			pending = append(pending, <-recoverCh)
		}
		var failed []string
		for _, p := range pending {
			if recoverFile(p) != nil {
				failed = append(failed, p)
			}
		}
		pending = failed
		if len(pending) == 0 {
			continue
		}
		select {
		case p := <-recoverCh:
			pending = append(pending, p)
		case <-time.After(time.Second):
		}
	}
}

// scanTemps lists the temporary segment files under dir.
func scanTemps(dir string) []string {
	var out []string
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		sub := filepath.Join(dir, e.Name())
		files, err := os.ReadDir(sub)
		if err != nil {
			continue
		}
		for _, x := range files {
			n := x.Name()
			if strings.HasPrefix(n, ".") && strings.HasSuffix(n, ".part") && x.Type().IsRegular() {
				out = append(out, filepath.Join(sub, n))
			}
		}
	}
	return out
}

// parseTempName reads the start time from ".<start>.<unique>.part".
func parseTempName(name string) (uint64, bool) {
	if !strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".part") {
		return 0, false
	}
	rest := name[1:]
	i := strings.IndexByte(rest, '.')
	if i <= 0 {
		return 0, false
	}
	digits := rest[:i]
	for j := 0; j < len(digits); j++ {
		if digits[j] < '0' || digits[j] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(digits, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// publish gives tmp the name final without ever replacing an existing file.
func publish(tmp, final string) error {
	dir := filepath.Dir(final)
	err := os.Link(tmp, final)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		if _, serr := os.Lstat(final); serr != nil {
			if rerr := os.Rename(tmp, final); rerr != nil {
				return rerr
			}
			_ = syncDir(dir)
			return nil
		}
	}
	if rerr := os.Remove(tmp); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
		return rerr
	}
	_ = syncDir(dir)
	return nil
}

// recoverFile keeps the complete fragments of a temporary file and names it.
// It returns an error only when trying again later may help.
func recoverFile(path string) error {
	start, okName := parseTempName(filepath.Base(path))
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if !okName {
		f.Close()
		return removeIfExists(path)
	}
	good, end, n := scanSegment(f)
	if n == 0 {
		f.Close()
		return removeIfExists(path)
	}
	if err := f.Truncate(good); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	return publish(path, filepath.Join(filepath.Dir(path), segName(start, end)))
}

func removeIfExists(p string) error {
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func readBoxHeader(f *os.File, pos, size int64) (int64, string, int64, bool) {
	var h [16]byte
	if pos+8 > size {
		return 0, "", 0, false
	}
	if _, err := f.ReadAt(h[:8], pos); err != nil {
		return 0, "", 0, false
	}
	sz := int64(binary.BigEndian.Uint32(h[:4]))
	typ := string(h[4:8])
	hdr := int64(8)
	if sz == 1 {
		if pos+16 > size {
			return 0, "", 0, false
		}
		if _, err := f.ReadAt(h[8:16], pos+8); err != nil {
			return 0, "", 0, false
		}
		v := binary.BigEndian.Uint64(h[8:16])
		if v > uint64(size) {
			return 0, "", 0, false
		}
		sz = int64(v)
		hdr = 16
	}
	if sz < hdr || pos+sz > size {
		return 0, "", 0, false
	}
	return sz, typ, hdr, true
}

// scanSegment walks ftyp, moov and then moof+mdat pairs, stopping at the
// first incomplete or inconsistent one. It returns the length of the valid
// prefix, the end time in ticks after the first PTS, and the sample count.
func scanSegment(f *os.File) (int64, uint64, int) {
	st, err := f.Stat()
	if err != nil {
		return 0, 0, 0
	}
	size := st.Size()
	var pos int64
	sz, typ, _, ok := readBoxHeader(f, pos, size)
	if !ok || typ != "ftyp" {
		return 0, 0, 0
	}
	pos += sz
	sz, typ, _, ok = readBoxHeader(f, pos, size)
	if !ok || typ != "moov" {
		return 0, 0, 0
	}
	pos += sz
	good := pos
	var end uint64
	n := 0
	seq := uint32(1)
	var data []byte
	for {
		msz, mtyp, mhdr, ok := readBoxHeader(f, pos, size)
		if !ok || mtyp != "moof" || mhdr != 8 || msz > 1<<20 {
			break
		}
		moof := make([]byte, msz)
		if _, err := f.ReadAt(moof, pos); err != nil {
			break
		}
		fi, ok := parseMoof(moof)
		if !ok || fi.seq != seq {
			break
		}
		dpos := pos + msz
		dsz, dtyp, dhdr, ok := readBoxHeader(f, dpos, size)
		if !ok || dtyp != "mdat" || uint64(dsz-dhdr) != fi.sizeSum {
			break
		}
		if fi.hasOffset && int64(fi.dataOffset) != msz+dhdr {
			break
		}
		need := int(dsz - dhdr)
		if cap(data) < need {
			data = make([]byte, need)
		}
		data = data[:need]
		if _, err := f.ReadAt(data, dpos+dhdr); err != nil {
			break
		}
		valid := true
		p := 0
		for _, s := range fi.sizes {
			if !validAU(data[p : p+int(s)]) {
				valid = false
				break
			}
			p += int(s)
		}
		if !valid {
			break
		}
		if e := fi.tfdt + fi.durSum; e > end {
			end = e
		}
		n += len(fi.sizes)
		pos = dpos + dsz
		good = pos
		seq++
	}
	return good, end, n
}

type fragInfo struct {
	seq        uint32
	tfdt       uint64
	durSum     uint64
	sizeSum    uint64
	sizes      []uint32
	dataOffset int32
	hasOffset  bool
}

func be32(b []byte) uint32 { return binary.BigEndian.Uint32(b) }

// eachBox calls fn for each child box in b; false if the layout is broken.
func eachBox(b []byte, fn func(typ string, body []byte) bool) bool {
	for len(b) > 0 {
		if len(b) < 8 {
			return false
		}
		sz := uint64(be32(b))
		if sz < 8 || sz > uint64(len(b)) {
			return false
		}
		if !fn(string(b[4:8]), b[8:sz]) {
			return false
		}
		b = b[sz:]
	}
	return true
}

func parseMoof(b []byte) (fragInfo, bool) {
	var fi fragInfo
	haveMfhd, haveTraf := false, false
	ok := eachBox(b[8:], func(typ string, body []byte) bool {
		switch typ {
		case "mfhd":
			if len(body) < 8 {
				return false
			}
			fi.seq = be32(body[4:])
			haveMfhd = true
		case "traf":
			if haveTraf {
				return false
			}
			haveTraf = true
			return parseTraf(body, &fi)
		}
		return true
	})
	return fi, ok && haveMfhd && haveTraf
}

func parseTraf(b []byte, fi *fragInfo) bool {
	var defDur, defSize uint32
	haveTfhd, haveTfdt := false, false
	var trun []byte
	ok := eachBox(b, func(typ string, body []byte) bool {
		switch typ {
		case "tfhd":
			if len(body) < 8 {
				return false
			}
			flags := be32(body) & 0xffffff
			p := 8
			if flags&0x1 != 0 {
				p += 8
			}
			if flags&0x2 != 0 {
				p += 4
			}
			if flags&0x8 != 0 {
				if len(body) < p+4 {
					return false
				}
				defDur = be32(body[p:])
				p += 4
			}
			if flags&0x10 != 0 {
				if len(body) < p+4 {
					return false
				}
				defSize = be32(body[p:])
			}
			haveTfhd = true
		case "tfdt":
			if len(body) < 8 {
				return false
			}
			if body[0] == 1 {
				if len(body) < 12 {
					return false
				}
				fi.tfdt = binary.BigEndian.Uint64(body[4:])
			} else {
				fi.tfdt = uint64(be32(body[4:]))
			}
			haveTfdt = true
		case "trun":
			if trun != nil {
				return false
			}
			trun = body
		}
		return true
	})
	if !ok || !haveTfhd || !haveTfdt || trun == nil || len(trun) < 8 {
		return false
	}
	flags := be32(trun) & 0xffffff
	count := uint64(be32(trun[4:]))
	p := 8
	if flags&0x1 != 0 {
		if len(trun) < p+4 {
			return false
		}
		fi.dataOffset = int32(be32(trun[p:]))
		fi.hasOffset = true
		p += 4
	}
	if flags&0x4 != 0 {
		p += 4
	}
	per := 0
	for _, bit := range []uint32{0x100, 0x200, 0x400, 0x800} {
		if flags&bit != 0 {
			per += 4
		}
	}
	if count == 0 || count > 1<<16 || p > len(trun) || uint64(len(trun)-p) < count*uint64(per) {
		return false
	}
	fi.sizes = make([]uint32, 0, count)
	for i := uint64(0); i < count; i++ {
		d, s := defDur, defSize
		if flags&0x100 != 0 {
			d = be32(trun[p:])
			p += 4
		}
		if flags&0x200 != 0 {
			s = be32(trun[p:])
			p += 4
		}
		if flags&0x400 != 0 {
			p += 4
		}
		if flags&0x800 != 0 {
			p += 4
		}
		fi.durSum += uint64(d)
		fi.sizeSum += uint64(s)
		fi.sizes = append(fi.sizes, s)
	}
	return true
}
