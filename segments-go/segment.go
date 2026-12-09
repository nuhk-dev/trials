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
	defaultDur    = 3600 // PTS ticks, for a frame that is alone in its timeline
	pts5s         = 450000
	pts60s        = 5400000
	pts2s         = 180000
)

var tmpSeq atomic.Uint64

// segment writes one segment file. The file starts as a hidden temp whose
// name carries its start time so recovery can name it without a clock.
type segment struct {
	dir      string
	start    uint64 // epoch + floor(first PTS / 90), in ms
	firstPTS uint64
	lastPTS  uint64
	count    int
	prevDur  uint64 // duration of the last frame, once its next is known

	seq       uint32 // fragments committed so far (mfhd sequence numbers)
	f         *os.File
	path      string
	committed int64  // bytes of committed (written+fsynced) fragments
	err       bool   // a write or fsync failed (disk full): frames dropped

	cCount  int    // frames in committed fragments
	cLast   uint64 // PTS of last committed frame
	cSecond uint64 // PTS of the committed frame before that

	pend      []sample
	pendBytes int
}

func newSegment(dir string, epoch uint64, width, height uint16, sps, pps []byte, first []byte, pts uint64, key bool) (*segment, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &segment{dir: dir, firstPTS: pts, lastPTS: pts, count: 1, start: epoch + pts/90}
	s.path = filepath.Join(dir, fmt.Sprintf(".s%d-%d", s.start, tmpSeq.Add(1)))
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	hdr := append(buildFTYP(), buildMoov(width, height, sps, pps, uint32(epoch/1000))...)
	if _, err := f.Write(hdr); err != nil {
		f.Close()
		os.Remove(s.path)
		return nil, err
	}
	s.f = f
	flags := uint32(sampleFlagsDelta)
	if key {
		flags = sampleFlagsKey
	}
	s.pend = []sample{{pts: pts, size: uint32(len(first)), flags: flags, payload: first}}
	s.pendBytes = len(first)
	return s, nil
}

func (s *segment) appendSample(p []byte, pts uint64, key bool) {
	if s.count >= 1 {
		s.prevDur = pts - s.lastPTS
	}
	s.lastPTS = pts
	s.count++
	flags := uint32(sampleFlagsDelta)
	if key {
		flags = sampleFlagsKey
	}
	s.pend = append(s.pend, sample{pts: pts, size: uint32(len(p)), flags: flags, payload: p})
	s.pendBytes += len(p)
}

// drop discards pending frames after a failed write and keeps the file
// consistent at the last committed fragment.
func (s *segment) drop() {
	s.err = true
	s.pend = nil
	s.pendBytes = 0
}

// flush writes everything pending as one moof+mdat and fsyncs it.
func (s *segment) flush() {
	if s == nil || len(s.pend) == 0 || s.f == nil {
		return
	}
	if s.err {
		// Try to resume after a disk-full: cut back to the last good fragment.
		if err := s.f.Truncate(s.committed); err != nil {
			s.drop()
			return
		}
		if err := s.f.Sync(); err != nil {
			s.drop()
			return
		}
		s.err = false
	}
	wrote := s.pend
	guess := s.prevDur
	if guess == 0 {
		guess = defaultDur
	}
	frag := buildFragment(s.seq+1, uint32(wrote[0].pts-s.firstPTS), wrote, guess)
	if _, err := s.f.Write(frag); err != nil {
		s.drop()
		return
	}
	s.committed += int64(len(frag))
	if err := s.f.Sync(); err != nil {
		s.committed -= int64(len(frag))
		s.f.Truncate(s.committed)
		s.drop()
		return
	}
	s.seq++
	for _, sm := range wrote {
		s.cSecond = s.cLast
		s.cLast = sm.pts
		s.cCount++
	}
	s.pend = nil
	s.pendBytes = 0
}

// length returns the segment length in ms per the naming formula, using the
// frames actually in committed fragments.
func (s *segment) length() uint64 {
	if s.cCount <= 1 {
		return defaultDur / 90
	}
	return (s.cLast - s.firstPTS + (s.cLast - s.cSecond)) / 90
}

func (s *segment) finalName() string {
	return fmt.Sprintf("%013d-%d.mp4", s.start, s.length())
}

// close commits the last fragment and gives the file its final name.
func (s *segment) close() {
	if s == nil || s.f == nil {
		return
	}
	s.flush()
	if s.cCount == 0 {
		s.f.Close()
		os.Remove(s.path)
		s.f = nil
		return
	}
	if err := s.f.Sync(); err != nil {
		log.Printf("segment %s final sync: %v", s.path, err)
	}
	s.f.Close()
	s.f = nil
	target := filepath.Join(s.dir, s.finalName())
	if err := os.Rename(s.path, target); err != nil {
		log.Printf("segment rename %s: %v", target, err)
		os.Remove(s.path)
		return
	}
	syncDir(s.dir)
}

func syncDir(dir string) {
	f, err := os.Open(dir)
	if err != nil {
		return
	}
	f.Sync()
	f.Close()
}

// lengthFor computes a segment length from relative PTS values (first frame
// at 0) as found in a written file: count 1 is alone, else the last frame
// takes the duration of the frame before it.
func lengthFor(count int, last, second uint64) uint64 {
	if count <= 1 {
		return defaultDur / 90
	}
	return (last + (last - second)) / 90
}

// scanSegment walks a written file's boxes and returns how many samples it
// holds, the last and second-to-last sample PTS relative to the first, and
// the byte offset of the end of the last complete moof+mdat pair.
func scanSegment(rd *bufio.Reader, fileSize int64) (count int, last, second int64, good int64) {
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
		return 0, 0, 0, 0
	}
	off += sz
	io.CopyN(io.Discard, rd, sz-8)
	typ, sz, err = hdr(off)
	if err != nil || typ != "moov" {
		return 0, 0, 0, 0
	}
	off += sz
	io.CopyN(io.Discard, rd, sz-8)
	for off < fileSize {
		fragStart := off
		typ, msz, err := hdr(off)
		if err != nil || typ != "moof" {
			return
		}
		body := make([]byte, msz-8)
		if _, err := io.ReadFull(rd, body); err != nil {
			return
		}
		base, durs, sumSizes, ok := parseMoof(body)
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
		for _, d := range durs {
			pts := int64(base + cum)
			second = last
			last = pts
			count++
			cum += uint64(d)
		}
		good = off
	}
	return
}

// parseMoof validates a moof body and returns its tfdt base plus the sample
// durations and total sample bytes from its trun.
func parseMoof(b []byte) (base uint64, durs []uint32, sumSizes uint64, ok bool) {
	mfhd := false
	var trun []byte
	for len(b) >= 8 {
		sz := int(binary.BigEndian.Uint32(b[0:4]))
		typ := string(b[4:8])
		if sz < 8 || sz > len(b) {
			return 0, nil, 0, false
		}
		body := b[8:sz]
		switch typ {
		case "mfhd":
			mfhd = true
		case "traf":
			t := body
			for len(t) >= 8 {
				tsz := int(binary.BigEndian.Uint32(t[0:4]))
				ttyp := string(t[4:8])
				if tsz < 8 || tsz > len(t) {
					return 0, nil, 0, false
				}
				tb := t[8:tsz]
				switch ttyp {
				case "tfdt":
					if tb[0] == 1 {
						if len(tb) < 12 {
							return 0, nil, 0, false
						}
						base = uint64(binary.BigEndian.Uint32(tb[4:8]))<<32 | uint64(binary.BigEndian.Uint32(tb[8:12]))
					} else {
						if len(tb) < 8 {
							return 0, nil, 0, false
						}
						base = uint64(binary.BigEndian.Uint32(tb[4:8]))
					}
				case "trun":
					trun = tb
				}
				t = t[tsz:]
			}
		}
		b = b[sz:]
	}
	if !mfhd || trun == nil || len(trun) < 12 {
		return 0, nil, 0, false
	}
	if binary.BigEndian.Uint32(trun[0:4])&0xFFFFFF != 0x000701 {
		return 0, nil, 0, false
	}
	n := int(binary.BigEndian.Uint32(trun[4:8]))
	if n <= 0 || len(trun) < 12+12*n {
		return 0, nil, 0, false
	}
	durs = make([]uint32, 0, n)
	p := trun[12:]
	for i := 0; i < n; i++ {
		d := binary.BigEndian.Uint32(p[0:4])
		sz := binary.BigEndian.Uint32(p[4:8])
		if d == 0 || sz == 0 {
			return 0, nil, 0, false
		}
		durs = append(durs, d)
		sumSizes += uint64(sz)
		p = p[12:]
	}
	return base, durs, sumSizes, true
}
