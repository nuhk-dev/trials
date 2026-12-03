package main

import (
	"bytes"
	"log"
	"time"
)

const (
	maxGap = 5 * 90000  // PTS step above this breaks the timeline
	keyCut = 2 * 90000  // keyframe this far after the first PTS starts a new segment
	maxCut = 60 * 90000 // any frame this far after the first PTS starts a new segment
	soloDur = 3600      // duration of a frame alone in its timeline
)

type frameRec struct {
	pts      uint64
	key      bool
	data     []byte
	recorded bool // belongs to the current segment
}

// worker owns all state of one camera connection; only its goroutine touches it.
type worker struct {
	videoDir string
	camDir   string
	epoch    uint64
	width    int
	height   int

	sps, pps []byte
	init     []byte

	havePrev bool
	prevPTS  uint64
	haveDur  bool
	lastDur  uint64
	open     *frameRec // last frame; its duration is not known yet
	seg      *segment
}

func (w *worker) run(ch <-chan event, wait <-chan struct{}, cam string, c *camConn) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("camera %s: internal error: %v", cam, r)
			c.nc.Close()
		}
		regMu.Lock()
		if registry[cam] == c {
			delete(registry, cam)
		}
		regMu.Unlock()
		close(c.done)
	}()
	if wait != nil {
		<-wait
	}
	t := time.NewTicker(tickInterval)
	defer t.Stop()
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				w.breakTimeline()
				return
			}
			switch ev.kind {
			case 'C':
				w.config(ev.sps, ev.pps)
			case 'F':
				w.frame(ev.key, ev.pts, ev.data)
			}
		case now := <-t.C:
			if w.seg != nil {
				w.seg.tick(now)
			}
		}
	}
}

func (w *worker) config(sps, pps []byte) {
	if w.sps != nil && bytes.Equal(sps, w.sps) && bytes.Equal(pps, w.pps) {
		return
	}
	if w.sps != nil {
		w.breakTimeline()
	}
	w.sps, w.pps = sps, pps
	w.init = buildInit(w.width, w.height, sps, pps)
}

func (w *worker) frame(key bool, pts uint64, data []byte) {
	if w.havePrev {
		if pts <= w.prevPTS || pts-w.prevPTS > maxGap {
			w.breakTimeline()
		} else {
			d := pts - w.prevPTS
			if w.open != nil && w.open.recorded && w.seg != nil {
				w.add(sample{pts: w.open.pts, dur: uint32(d), key: w.open.key, data: w.open.data})
			}
			w.open = nil
			w.lastDur, w.haveDur = d, true
		}
	}
	if s := w.seg; s != nil && ((key && pts >= s.firstPTS+keyCut) || pts >= s.firstPTS+maxCut) {
		w.endSeg()
	}
	if w.seg == nil && key {
		w.seg = w.newSeg(pts, w.init)
	}
	w.open = &frameRec{pts: pts, key: key, data: data, recorded: w.seg != nil}
	w.prevPTS, w.havePrev = pts, true
}

// breakTimeline ends the timeline: the last frame gets the previous frame's
// duration (or soloDur) and the segment is closed.
func (w *worker) breakTimeline() {
	if w.open != nil {
		if w.open.recorded && w.seg != nil {
			d := uint64(soloDur)
			if w.haveDur {
				d = w.lastDur
			}
			w.add(sample{pts: w.open.pts, dur: uint32(d), key: w.open.key, data: w.open.data})
		}
		w.open = nil
	}
	w.endSeg()
	w.havePrev = false
	w.haveDur = false
}

func (w *worker) endSeg() {
	if w.seg != nil {
		w.seg.finish()
		w.seg = nil
	}
}

func (w *worker) newSeg(pts uint64, init []byte) *segment {
	return &segment{
		videoDir: w.videoDir,
		camDir:   w.camDir,
		start:    w.epoch + pts/90,
		firstPTS: pts,
		init:     init,
	}
}

func (w *worker) add(smp sample) {
	s := w.seg
	s.pending = append(s.pending, smp)
	s.pendingBytes += len(smp.data)
	if s.pendingBytes >= flushBytes && !s.failing {
		if s.writeFragment() == nil {
			return
		}
	}
	if s.failing && s.pendingBytes > pendingCap {
		w.overflow()
	}
}

// overflow runs when writes keep failing and too much is held in memory:
// what is on disk becomes a segment, and recording continues in memory from
// the most recent keyframe (or the next one).
func (w *worker) overflow() {
	s := w.seg
	k := -1
	for i := len(s.pending) - 1; i >= 1; i-- {
		if s.pending[i].key {
			k = i
			break
		}
	}
	if k < 0 && s.seq > 0 && len(s.pending) > 0 && s.pending[0].key {
		k = 0
	}
	var keep []sample
	if k >= 0 {
		keep = append([]sample(nil), s.pending[k:]...)
	}
	s.pending = nil
	s.pendingBytes = 0
	s.finish()
	if k < 0 {
		w.seg = nil
		return
	}
	ns := w.newSeg(keep[0].pts, s.init)
	ns.pending = keep
	for i := range keep {
		ns.pendingBytes += len(keep[i].data)
	}
	ns.failing = true
	w.seg = ns
}
