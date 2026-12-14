package main

import (
	"fmt"
	"os"
	"sync/atomic"
)

var tmpSeq uint64

// durFieldOff is the file offset (within a fragment written by appendFrame)
// of the last sample's duration field: every fragment is a fixed 96-byte
// moof + mdat, and the trun duration field sits at moof offset 84.
const durFieldOff = 84

// segment is one fragmented-MP4 file under construction. Every fragment
// (moof+mdat) is written and fdatasync'ed before the frame is acknowledged,
// so the file on disk is always a valid (if short) segment up to the last
// acknowledged frame. It keeps a name starting with "." until close.
type segment struct {
	f    *os.File
	dir  string
	path string

	firstPTS uint64
	epoch    uint64
	seq      uint32 // mfhd sequence number, rising from 1
	size     int64  // end of the last durably-written fragment

	count   int
	lastPTS uint64
	prevPTS uint64 // second-to-last sample PTS (for the duration rule)
	durOff  int64  // file offset of the last sample's duration field, -1 if none
}

func segName(start, length uint64) string {
	return fmt.Sprintf("%013d-%d.mp4", start, length)
}

// openSegment creates the temp file for a new segment starting at pts and
// writes ftyp+moov, durably.
func openSegment(vd, camera string, epoch, pts uint64, cfg *config, width, height uint16) (*segment, error) {
	dir := vd + "/" + camera
	if err := os.Mkdir(dir, 0o755); err == nil {
		fsyncDir(vd)
	} else if !os.IsExist(err) {
		return nil, err
	}
	name := fmt.Sprintf(".w-%d-%d-%d-%d", pts, epoch, os.Getpid(), atomic.AddUint64(&tmpSeq, 1))
	path := dir + "/" + name
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	hdr := buildHeader(cfg.sps, cfg.pps, width, height)
	if _, err := f.WriteAt(hdr, 0); err != nil {
		f.Close()
		os.Remove(path)
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return nil, err
	}
	return &segment{f: f, dir: dir, path: path, firstPTS: pts, epoch: epoch,
		seq: 1, size: int64(len(hdr)), durOff: -1}, nil
}

// appendFrame writes one moof+mdat fragment and forces it to disk. The
// duration of the sample appended before this one is patched to the PTS
// difference (the duration of the newest sample is settled at close).
// On failure the file is truncated back to the last durable fragment end.
func (s *segment) appendFrame(key bool, pts uint64, au []byte) error {
	if s.count > 0 {
		if _, err := s.f.WriteAt(u32(uint32(pts-s.lastPTS)), s.durOff); err != nil {
			return err
		}
	}
	moof := buildMoof(s.seq, uint32(pts-s.firstPTS), uint32(len(au)), key)
	b := make([]byte, 0, len(moof)+8+len(au))
	b = append(b, moof...)
	b = append(b, box("mdat", au)...)
	if _, err := s.f.WriteAt(b, s.size); err != nil {
		s.f.Truncate(s.size)
		return err
	}
	if err := s.f.Sync(); err != nil {
		s.f.Truncate(s.size)
		return err
	}
	s.durOff = s.size + durFieldOff
	s.size += int64(len(b))
	s.seq++
	s.prevPTS = s.lastPTS
	s.lastPTS = pts
	s.count++
	return nil
}

// lastDur is the duration rule for the last sample of a segment: the gap to
// the next frame when that frame is known and follows (the 2 s / 60 s cut
// rules), otherwise the duration of the sample before it, 3600 if it is the
// only sample.
func lastDur(hasNext bool, nextPTS, last, prev uint64, count int) uint64 {
	switch {
	case hasNext && nextPTS > last:
		return nextPTS - last
	case count >= 2:
		return last - prev
	}
	return 3600
}

// closeWith patches the last sample's duration, then renames the segment to
// its final name (or drops it if it holds no frames).
func (s *segment) closeWith(hasNext bool, nextPTS uint64) {
	dur := uint64(3600)
	if s.count > 0 {
		dur = lastDur(hasNext, nextPTS, s.lastPTS, s.prevPTS, s.count)
		if _, err := s.f.WriteAt(u32(uint32(dur)), s.durOff); err == nil {
			s.f.Sync() // best effort; the fragment data is already durable
		}
	}
	s.f.Close()
	if s.count == 0 {
		os.Remove(s.path)
		return
	}
	length := (s.lastPTS + dur - s.firstPTS) / 90
	start := s.epoch + s.firstPTS/90
	final := s.dir + "/" + segName(start, length)
	if _, err := os.Stat(final); err == nil {
		os.Remove(s.path) // keep the existing named segment untouched
		return
	}
	if err := os.Rename(s.path, final); err != nil {
		os.Remove(s.path)
		return
	}
	fsyncDir(s.dir)
}
