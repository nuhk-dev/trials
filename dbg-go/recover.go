package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var segNameRe = regexp.MustCompile(`^[0-9]{13}-[0-9]+\.mp4$`)

// recoverAll scans $VIDEO_DIR after a restart: every temp file left by a
// crashed run is truncated to its last complete fragment and renamed to its
// segment name. Non-segment, non-temp files are removed.
func recoverAll(vd string) {
	ents, err := os.ReadDir(vd)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !e.IsDir() {
			os.Remove(filepath.Join(vd, e.Name())) // not ours; keep the dir clean
			continue
		}
		if !camRe.MatchString(e.Name()) {
			continue
		}
		dir := filepath.Join(vd, e.Name())
		files, _ := os.ReadDir(dir)
		for _, f := range files {
			n := f.Name()
			if strings.HasPrefix(n, ".w-") {
				recoverTemp(filepath.Join(dir, n))
			}
		}
		files, _ = os.ReadDir(dir)
		empty := true
		for _, f := range files {
			n := f.Name()
			switch {
			case segNameRe.MatchString(n):
				empty = false
			case strings.HasPrefix(n, "."):
				// a temp file we cannot interpret: leave it (never delete data)
			default:
				os.Remove(filepath.Join(dir, n))
			}
		}
		if empty {
			os.Remove(dir)
		}
	}
	fsyncDir(vd)
}

// recoverTemp finalizes one .w-<firstPTS>-<epoch>-<pid>-<n> temp file.
func recoverTemp(path string) {
	name := filepath.Base(path)
	parts := strings.Split(name[len(".w-"):], "-")
	if len(parts) < 2 {
		return
	}
	first, err1 := strconv.ParseUint(parts[0], 10, 64)
	epoch, err2 := strconv.ParseUint(parts[1], 10, 64)
	if err1 != nil || err2 != nil {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	end, n, last, prev, mstart, ok := scanFragments(data, first)
	if !ok {
		return // header damaged: leave the file as it is
	}
	if n == 0 {
		os.Remove(path) // no complete frame in it: nothing to keep
		return
	}
	if int64(len(data)) > end {
		if err := os.Truncate(path, end); err != nil {
			return
		}
	}
	dur := lastDur(false, 0, last, prev, n)
	if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
		// settle the last sample's duration (the next frame never arrived)
		if _, err := f.WriteAt(u32(uint32(dur)), int64(mstart)+durFieldOff); err == nil {
			f.Sync()
		}
		f.Close()
	}
	length := (last + dur - first) / 90
	start := epoch + first/90
	dir := filepath.Dir(path)
	final := filepath.Join(dir, segName(start, length))
	if _, err := os.Stat(final); err == nil {
		os.Remove(path) // keep the existing named segment untouched
		return
	}
	if err := os.Rename(path, final); err != nil {
		return // keep the dot-named file: its frames are durable, name it later
	}
	fsyncDir(dir)
}

// scanFragments walks the top-level boxes of a (possibly torn) temp file.
// It returns the byte offset just after the last complete fragment, the
// total sample count, the last and second-to-last sample PTS, and the
// offset of the last moof (for patching the last sample's duration;
// ^0 when there is no complete fragment).
func scanFragments(data []byte, firstPTS uint64) (end int64, n int, last, prev, mstart uint64, ok bool) {
	off := 0
	mstart = ^uint64(0)
	var prevFragPTS uint64
	st := func(s int) bool { return s < len(data) }
	if !st(8) {
		return 0, 0, 0, 0, 0, false
	}
	if string(data[4:8]) != "ftyp" {
		return 0, 0, 0, 0, 0, false
	}
	sz := int(binary.BigEndian.Uint32(data[:4]))
	if sz < 8 || !st(sz+8) || string(data[sz+4:sz+8]) != "moov" {
		return 0, 0, 0, 0, 0, false
	}
	off = sz + int(intAt(data, sz))
	if !st(off) {
		return int64(off), 0, 0, 0, 0, true // header only
	}
	for st(off+8) {
		sz := int(intAt(data, off))
		typ := string(data[off+4 : off+8])
		if sz < 8 || off+sz > len(data) {
			break
		}
		if typ == "moof" {
			moofStart := off
			base, count, sum, ok := parseMoof(data[off+8 : off+sz])
			if !ok {
				break
			}
			moff := off + sz
			if !st(moff+8) {
				break
			}
			msz := int(intAt(data, moff))
			if string(data[moff+4:moff+8]) != "mdat" || msz != 8+sum || moff+msz > len(data) {
				break
			}
			p := firstPTS + uint64(base)
			if n > 0 && p <= last {
				break
			}
			if count >= 2 {
				prev = p + uint64(count-2)*3600
			} else {
				prev = prevFragPTS
			}
			last = p + uint64(count-1)*3600
			prevFragPTS = last
			n += count
			off = moff + msz
			end = int64(off)
			mstart = uint64(moofStart)
			continue
		}
		break // ftyp/moov already seen; anything else stops the scan
	}
	return end, n, last, prev, mstart, true
}

func intAt(b []byte, i int) uint32 { return binary.BigEndian.Uint32(b[i:]) }

// parseMoof returns tfdt base, sample count and total sample bytes of a
// one-traf, one-trun moof as written by this program.
func parseMoof(payload []byte) (base uint32, count int, sum int, ok bool) {
	boxes, err := parseBoxes(payload)
	if err != nil {
		return
	}
	for _, b := range boxes {
		switch b.typ {
		case "tfdt":
			if len(b.data) < 8 || intAt(b.data, 0)&0xFF000000 != 0 {
				return 0, 0, 0, false
			}
			base = intAt(b.data, 4)
		case "traf":
			tboxes, err := parseBoxes(b.data)
			if err != nil {
				return 0, 0, 0, false
			}
			for _, t := range tboxes {
				if t.typ == "tfdt" {
					if len(t.data) < 8 || intAt(t.data, 0)&0xFF000000 != 0 {
						return 0, 0, 0, false
					}
					base = intAt(t.data, 4)
				}
				if t.typ == "trun" {
					count, sum, ok = parseTrun(t.data)
					if !ok {
						return 0, 0, 0, false
					}
				}
			}
		}
	}
	if count == 0 {
		return 0, 0, 0, false
	}
	return base, count, sum, true
}

// parseTrun parses the trun body (version/flags, sample_count, optional
// data_offset, then per-sample fields as flagged).
func parseTrun(d []byte) (count int, sum int, ok bool) {
	if len(d) < 8 {
		return 0, 0, false
	}
	vf := intAt(d, 0)
	count = int(intAt(d, 4))
	if count <= 0 || count > 1<<20 {
		return 0, 0, false
	}
	flags := vf & 0x00FFFFFF
	i := 8
	if flags&0x000001 != 0 {
		i += 4
	}
	if flags&0x000004 != 0 {
		i += 4
	}
	for k := 0; k < count; k++ {
		if flags&0x000100 != 0 {
			i += 4
		}
		if flags&0x000200 != 0 {
			if i+4 > len(d) {
				return 0, 0, false
			}
			sum += int(intAt(d, i))
			i += 4
		} else {
			return 0, 0, false // writer always sets sample sizes
		}
		if flags&0x000400 != 0 {
			i += 4
		}
		if flags&0x000800 != 0 {
			i += 4
		}
	}
	return count, sum, true
}

type pbox struct {
	typ  string
	data []byte
}

func parseBoxes(b []byte) ([]pbox, error) {
	var out []pbox
	off := 0
	for off+8 <= len(b) {
		sz := int(intAt(b, off))
		if sz < 8 || off+sz > len(b) {
			return nil, fmt.Errorf("box at %d torn", off)
		}
		out = append(out, pbox{string(b[off+4 : off+8]), b[off+8 : off+sz]})
		off += sz
	}
	if off != len(b) {
		return nil, fmt.Errorf("trailing bytes")
	}
	return out, nil
}
