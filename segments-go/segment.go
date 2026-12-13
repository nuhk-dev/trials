package main

import (
	"fmt"
	"os"
	"sync/atomic"
)

var tmpSeq uint64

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
		seq: 1, size: int64(len(hdr))}, nil
}

// appendFrame writes one moof+mdat fragment and forces it to disk.
// On failure the file is truncated back to the last durable fragment end.
func (s *segment) appendFrame(key bool, pts uint64, au []byte) error {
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
	s.size += int64(len(b))
	s.seq++
	s.prevPTS = s.lastPTS
	s.lastPTS = pts
	s.count++
	return nil
}

// closeWith renames the segment to its final name (or drops it if it holds
// no frames). hasNext tells that the frame that ended this segment is known
// (the 2 s keyframe rule, the 60 s rule); otherwise the last frame takes the
// duration of the frame before it (3600 ticks if it is the only frame).
func (s *segment) closeWith(hasNext bool, nextPTS uint64) {
	s.f.Close()
	if s.count == 0 {
		os.Remove(s.path)
		return
	}
	dur := uint64(3600)
	switch {
	case hasNext && nextPTS > s.lastPTS:
		dur = nextPTS - s.lastPTS
	case s.count >= 2:
		dur = s.lastPTS - s.prevPTS
	}
	length := (s.lastPTS + dur - s.firstPTS) / 90
	start := s.epoch + s.firstPTS/90
	final := s.dir + "/" + segName(start, length)
	if _, err := os.Stat(final); err == nil {
		return // keep the existing named segment untouched
	}
	if err := os.Rename(s.path, final); err != nil {
		return
	}
	fsyncDir(s.dir)
}
