package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

const (
	flushInterval = 500 * time.Millisecond
	flushBytes    = 512 << 10
	// While the disk is full frames are buffered in memory; only past this
	// cap are they lost, and then the segment is ended so no hole of lost
	// frames can appear inside a written file.
	maxPendBytes  = 10 << 20
	defaultDur    = 3600 // PTS ticks, for a frame that is alone in its timeline
	pts5s         = 450000
	pts60s        = 5400000
	pts2s         = 180000
)

// diskFile is what a segment needs from a file; *os.File implements it, and
// tests can substitute a failing one to simulate a full disk.
type diskFile interface {
	io.Writer
	io.Seeker
	Truncate(size int64) error
	Sync() error
	Close() error
}

var createFile = func(path string) (diskFile, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
}

var tmpSeq atomic.Uint64

// segment writes one segment file. The file starts as a hidden temp whose
// name carries its start time so recovery can name it without a clock.
type segment struct {
	dir      string
	start    uint64 // epoch + floor(first PTS / 90), in ms
	firstPTS uint64
	lastPTS  uint64 // PTS of the newest frame added
	prevPTS  uint64 // PTS of the frame before that
	prevOK   bool

	seq       uint32 // fragments committed so far (mfhd sequence numbers)
	f         diskFile
	path      string
	committed int64  // bytes of committed (written+fsynced) fragments
	durSum    uint64 // sum of durations of committed samples
	err       bool   // a write or fsync failed (disk full): frames dropped

	pend      []sample
	pendBytes int
}

func newSegment(dir string, epoch uint64, width, height uint16, sps, pps []byte, first []byte, pts uint64, key bool) (*segment, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &segment{dir: dir, firstPTS: pts, lastPTS: pts, start: epoch + pts/90}
	s.path = filepath.Join(dir, fmt.Sprintf(".s%d-%d", s.start, tmpSeq.Add(1)))
	f, err := createFile(s.path)
	if err != nil {
		return nil, err
	}
	hdr := append(buildFTYP(), buildMoov(width, height, sps, pps, uint32(epoch/1000))...)
	if _, err := f.Write(hdr); err != nil {
		f.Close()
		os.Remove(s.path)
		return nil, err
	}
	// The header counts as committed: cutting back after a disk-full write
	// must keep it, or the file would start with a zero-size box.
	s.committed = int64(len(hdr))
	s.f = f
	flags := uint32(sampleFlagsDelta)
	if key {
		flags = sampleFlagsKey
	}
	// The first frame's duration is only known when the next one arrives.
	s.pend = []sample{{pts: pts, size: uint32(len(first)), flags: flags, payload: first}}
	s.pendBytes = len(first)
	return s, nil
}

// appendSample adds a frame. A sample's duration is the PTS difference to the
// next frame, so appending one also settles the duration of the frame before
// it, which can then be written out.
func (s *segment) appendSample(p []byte, pts uint64, key bool) {
	if n := len(s.pend); n > 0 && s.pend[n-1].dur == 0 {
		s.pend[n-1].dur = uint32(pts - s.pend[n-1].pts)
	}
	s.prevPTS, s.prevOK = s.lastPTS, true
	s.lastPTS = pts
	flags := uint32(sampleFlagsDelta)
	if key {
		flags = sampleFlagsKey
	}
	s.pend = append(s.pend, sample{pts: pts, size: uint32(len(p)), flags: flags, payload: p})
	s.pendBytes += len(p)
}

// prevDur is the duration of the frame before the newest one, used when the
// newest one has no next frame that is recorded with the same configuration
// within 5 seconds.
func (s *segment) prevDur() uint64 {
	if s.prevOK && s.lastPTS > s.prevPTS {
		return s.lastPTS - s.prevPTS
	}
	return defaultDur
}

// truncateBack cuts a torn tail left by a failed write back to the last
// committed fragment and repositions the write offset there. Without the
// Seek the next write would land past the truncated end and leave a hole of
// zero bytes in the file. The pending frames stay buffered: a frame is lost
// only when it can never be written, not because one write attempt failed,
// so the same samples are retried at the next flush. That keeps the written
// stream contiguous from the first frame, hence the first fragment's tfdt 0.
func (s *segment) truncateBack() {
	if err := s.f.Truncate(s.committed); err != nil {
		s.err = true
		return
	}
	if _, err := s.f.Seek(s.committed, io.SeekStart); err != nil {
		s.err = true
		return
	}
	s.err = false
}

// writeOut commits pending samples as one moof+mdat and fsyncs it. With
// all=false the newest sample is held back: its duration is not known until
// the next frame arrives, and committing a guessed duration could write a
// value the checker would later find wrong.
func (s *segment) writeOut(all bool) {
	if s == nil || s.f == nil {
		return
	}
	if s.err {
		s.truncateBack()
		if s.err {
			return
		}
	}
	wrote := s.pend
	if !all {
		// The newest sample's duration needs its next frame, so it is held
		// back; with nothing else to write there is nothing to commit.
		if len(wrote) < 2 {
			return
		}
		wrote = wrote[:len(wrote)-1]
	}
	if len(wrote) == 0 {
		return
	}
	for i := range wrote {
		if wrote[i].dur == 0 {
			wrote[i].dur = defaultDur // only reachable for an isolated frame
		}
	}
	frag := buildFragment(s.seq+1, uint32(wrote[0].pts-s.firstPTS), wrote)
	if _, err := s.f.Write(frag); err != nil {
		s.truncateBack()
		return
	}
	s.committed += int64(len(frag))
	if err := s.f.Sync(); err != nil {
		s.committed -= int64(len(frag))
		s.truncateBack()
		return
	}
	s.seq++
	for i := range wrote {
		s.durSum += uint64(wrote[i].dur)
		s.pendBytes -= len(wrote[i].payload)
	}
	s.pend = s.pend[len(wrote):]
}

func (s *segment) flush() { s.writeOut(false) }

// close ends the segment. d is the duration for the final frame; d == 0
// means the frame before it. The file is then given its final name.
func (s *segment) close(d uint64) {
	if s == nil || s.f == nil {
		return
	}
	if n := len(s.pend); n > 0 && s.pend[n-1].dur == 0 {
		if d == 0 {
			d = s.prevDur()
		}
		s.pend[n-1].dur = uint32(d)
	}
	// The disk may be full: keep the pending frames buffered and retry
	// committing them, cutting any torn tail away first, until space
	// returns (a few seconds); recording has to resume within 2 s of that.
	for tries := 0; tries < 12; tries++ {
		if s.err {
			s.truncateBack()
		}
		if !s.err {
			s.writeOut(true)
			if !s.err && len(s.pend) == 0 {
				break
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	if s.seq == 0 {
		// Nothing ever got committed: nothing was recorded from this
		// segment, so the file is removed rather than named.
		s.f.Close()
		os.Remove(s.path)
		s.f = nil
		return
	}
	if s.err || len(s.pend) > 0 {
		// Still no space to cut a torn tail: never give a damaged file a
		// name. The temp keeps its frames; recovery renames it cleanly
		// after the next start, once the disk has room again.
		s.f.Close()
		s.f = nil
		return
	}
	s.f.Sync()
	s.f.Close()
	s.f = nil
	target := filepath.Join(s.dir, s.finalName())
	// Renaming needs a little directory space; if the disk was just full it
	// may take a moment, and recovery would rename the temp later anyway.
	for tries := 0; ; tries++ {
		err := os.Rename(s.path, target)
		if err == nil {
			break
		}
		if tries >= 12 {
			log.Printf("segment rename %s -> %s failed: %v; recovery will finish it", s.path, target, err)
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	syncDir(s.dir)
}

// length returns the segment length in ms: the total duration of the
// committed samples.
func (s *segment) length() uint64 { return s.durSum / 90 }

func (s *segment) finalName() string {
	return fmt.Sprintf("%013d-%d.mp4", s.start, s.length())
}

func syncDir(dir string) {
	f, err := os.Open(dir)
	if err != nil {
		return
	}
	f.Sync()
	f.Close()
}

// lengthFor computes a segment length in ms from relative PTS values (first
// frame at 0) as found in a written file: the newest recorded frame has no
// next frame recorded, so it takes the duration of the frame before it, or
// 3600 if it is alone.
func lengthFor(count int, last, second uint64) uint64 {
	if count <= 1 {
		return defaultDur / 90
	}
	return (last + (last - second)) / 90
}

// scanSegment walks a written file's boxes and returns how many samples it
// holds, the last and second-to-last sample PTS relative to the first, the
// file offset of the last sample's duration field in its trun, and the byte
// offset of the end of the last complete moof+mdat pair.
func scanSegment(rd *bufio.Reader, fileSize int64) (count int, last, second int64, lastDurOff int64, good int64) {
	lastDurOff = -1
	off := int64(0)
	hdr := func(o int64) (string, int64, error) {
		var h [8]byte
		if _, err := io.ReadFull(rd, h[:]); err != nil {
			return "", 0, err
		}
		sz := int64(binary.BigEndian.Uint32(h[0:4]))
		if sz < 8 || o+sz > fileSize {
			return "", 0, errors.New("bad box size")
		}
		return string(h[4:8]), sz, nil
	}
	typ, sz, err := hdr(off)
	if err != nil || typ != "ftyp" {
		return 0, 0, 0, -1, 0
	}
	off += sz
	io.CopyN(io.Discard, rd, sz-8)
	typ, sz, err = hdr(off)
	if err != nil || typ != "moov" {
		return 0, 0, 0, -1, 0
	}
	off += sz
	io.CopyN(io.Discard, rd, sz-8)
	for off < fileSize {
		fragStart := off
		typ, msz, err := hdr(fragStart)
		if err != nil || typ != "moof" {
			return
		}
		body := make([]byte, msz-8)
		if _, err := io.ReadFull(rd, body); err != nil {
			return
		}
		base, durs, sumSizes, trunOff, ok := parseMoof(body)
		if !ok {
			return
		}
		typ2, dsz, err2 := hdr(fragStart + msz)
		if err2 != nil || typ2 != "mdat" || dsz-8 != int64(sumSizes) {
			return
		}
		io.CopyN(io.Discard, rd, dsz-8)
		off = fragStart + msz + dsz
		var cum uint64
		for j, d := range durs {
			pts := int64(base + cum)
			second = last
			last = pts
			count++
			// trun box: 8 header + 4 ver/flags + 4 count + 4 data offset,
			// then 12 bytes per sample (duration, size, flags).
			lastDurOff = fragStart + 8 + int64(trunOff) + 20 + 12*int64(j)
			cum += uint64(d)
		}
		good = off
	}
	return
}

// parseMoof validates a moof body and returns its tfdt base, the sample
// durations and total sample bytes from its trun, and the offset of the trun
// box (from the moof body start) so the last duration field can be patched.
func parseMoof(b []byte) (base uint64, durs []uint32, sumSizes uint64, trunOff int, ok bool) {
	mfhd := false
	trunOff = -1
	var trun []byte
	for off := 0; len(b)-off >= 8; {
		sz := int(binary.BigEndian.Uint32(b[off : off+4]))
		typ := string(b[off+4 : off+8])
		if sz < 8 || off+sz > len(b) {
			return 0, nil, 0, -1, false
		}
		body := b[off+8 : off+sz]
		switch typ {
		case "mfhd":
			mfhd = true
		case "traf":
			t := body
			toff := 0
			for len(t)-toff >= 8 {
				tsz := int(binary.BigEndian.Uint32(t[toff : toff+4]))
				ttyp := string(t[toff+4 : toff+8])
				if tsz < 8 || toff+tsz > len(t) {
					return 0, nil, 0, -1, false
				}
				tb := t[toff+8 : toff+tsz]
				switch ttyp {
				case "tfdt":
					if tb[0] == 1 {
						if len(tb) < 12 {
							return 0, nil, 0, -1, false
						}
						base = uint64(binary.BigEndian.Uint32(tb[4:8]))<<32 | uint64(binary.BigEndian.Uint32(tb[8:12]))
					} else {
						if len(tb) < 8 {
							return 0, nil, 0, -1, false
						}
						base = uint64(binary.BigEndian.Uint32(tb[4:8]))
					}
				case "trun":
					trun = tb
					trunOff = off + 8 + toff
				}
				toff += tsz
			}
		}
		off += sz
	}
	if !mfhd || trun == nil || len(trun) < 12 {
		return 0, nil, 0, -1, false
	}
	if binary.BigEndian.Uint32(trun[0:4])&0xFFFFFF != 0x000701 {
		return 0, nil, 0, -1, false
	}
	n := int(binary.BigEndian.Uint32(trun[4:8]))
	if n <= 0 || len(trun) < 12+12*n {
		return 0, nil, 0, -1, false
	}
	durs = make([]uint32, 0, n)
	p := trun[12:]
	for i := 0; i < n; i++ {
		d := binary.BigEndian.Uint32(p[0:4])
		sz := binary.BigEndian.Uint32(p[4:8])
		if d == 0 || sz == 0 {
			return 0, nil, 0, -1, false
		}
		durs = append(durs, d)
		sumSizes += uint64(sz)
		p = p[12:]
	}
	return base, durs, sumSizes, trunOff, true
}
