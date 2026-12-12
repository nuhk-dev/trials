package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"time"
)

// pipeline turns interleaved RTP/RTCP of one session into recorder messages.
// It is driven from the single session goroutine (no locks).
type pipeline struct {
	name string
	sink sinkOut

	wantPT int
	rtpCh  int
	rtcpCh int

	// RTP stream filter
	ssrc    uint32
	ssrcSet bool
	seqInit bool
	lastSeq uint16

	// 32-bit timestamp unwrapping shared by RTP and SR
	unwInit bool
	unwPrev uint32
	unwExt  uint64

	// first sender report gate
	srSeen bool
	srExt  uint64
	epoch  int64

	// configuration
	sps       []byte
	pps       []byte
	lastSPS   []byte
	lastPPS   []byte
	sentGen   uint32 // recorder connection generation H/C were sent on
	width     int
	height    int
	dimsValid bool

	// frame in progress
	act      bool
	fTs      uint32
	fExt     uint64
	fnts     [][]byte
	fkey     bool
	flost    bool
	fu       fuState
	carry    bool // lost frames propagate until an unlost keyframe
	started  bool
	cfgChanged bool // frame size changed: new recorder connection
	delivered bool
	rtpArrived  bool
	lastRTP     time.Time
}

func newPipeline(name string, out sinkOut) *pipeline {
	// sentGen starts impossible so the very first delivered frame is treated
	// as belonging to a brand-new recorder connection and sends H and C.
	return &pipeline{name: name, sink: out, wantPT: -1, rtpCh: 0, rtcpCh: 1, sentGen: ^uint32(0)}
}

func (pl *pipeline) onInterleaved(ch byte, data []byte) error {
	switch int(ch) {
	case pl.rtpCh:
		return pl.onRTP(data)
	case pl.rtcpCh:
		return pl.onRTCP(data)
	}
	return nil // other channels are none of our business
}

func (pl *pipeline) onRTP(b []byte) error {
	p, err := parseRTP(b)
	if err != nil {
		return err
	}
	pl.rtpArrived = true
	pl.lastRTP = time.Now()
	if !pl.ssrcSet {
		pl.ssrc = p.ssrc
		pl.ssrcSet = true
	}
	if int(p.pt) != pl.wantPT || p.ssrc != pl.ssrc {
		return nil // ignore foreign payload type / SSRC
	}
	gap := false
	if !pl.seqInit {
		pl.seqInit = true
		pl.lastSeq = p.seq - 1
	}
	d := (uint32(p.seq) + 65536 - uint32(pl.lastSeq)) % 65536
	if d == 0 {
		return nil // duplicate
	}
	// A forward jump is a gap; a jump whose unsigned distance is >= 2^15 is a
	// late/reordered packet (going backwards), not a gap of 32k packets.
	if d > 1 && d < 1<<15 {
		gap = true // d-1 packets missing
	}
	pl.lastSeq = p.seq
	ext := pl.unwrap(p.ts)

	// A gap loses the frame in progress and the frame of the packet after it.
	if gap && pl.act {
		pl.flost = true
	}
	if !pl.act {
		pl.act = true
		pl.fTs, pl.fExt = p.ts, ext
		pl.fnts, pl.fkey = nil, false
		pl.flost = gap // frame of the packet after the gap is lost
	} else if p.ts != pl.fTs {
		pl.finish() // completed by a packet of another timestamp
		pl.act = true
		pl.fTs, pl.fExt = p.ts, ext
		pl.fnts, pl.fkey = nil, false
		pl.flost = gap
	}

	nals, err := depacketize(p.payload, &pl.fu)
	if err != nil {
		pl.flost = true // any other type loses the frame it is in
	}
	for _, n := range nals {
		if n[0]&0x1f == 5 {
			pl.fkey = true
		}
		pl.fnts = append(pl.fnts, n)
	}
	if p.marker {
		pl.finish()
	}
	return nil
}

// finish evaluates the frame in progress and passes it on if valid.
func (pl *pipeline) finish() {
	if !pl.act {
		return
	}
	pl.act = false
	nals := pl.pluckNals()
	key := pl.fkey
	lostThis := pl.flost
	pl.fu.reset()

	// SPS/PPS are the session configuration: they are taken out of every
	// completed frame, delivered or not.
	var kept [][]byte
	for _, n := range nals {
		switch n[0] & 0x1f {
		case 7: // SPS
			pl.setSPS(n)
		case 8: // PPS
			pl.pps = append([]byte(nil), n...)
		default:
			kept = append(kept, n)
		}
	}

	// A frame-size change starts a new recorder connection (H, C and a
	// keyframe again) while the camera session itself continues; the frame
	// that carried the new SPS is passed on as the connection's keyframe.
	if pl.cfgChanged {
		pl.cfgChanged = false
		pl.sink.restart()
		pl.started = false
	}

	if len(kept) == 0 {
		return // a frame with nothing else left in it is not a frame
	}

	// A lost frame takes every frame after it with it, up to a keyframe
	// that is not itself lost.
	lost := lostThis || (pl.carry && !key)
	pl.carry = lost

	if !pl.srSeen || lost {
		return
	}
	if pl.fExt < pl.srExt {
		return // negative PTS is dropped
	}
	newConn := pl.sentGen != pl.sink.generation()
	if (!pl.started || newConn) && !key {
		return // first frame on a recorder connection is a keyframe
	}
	if pl.sendFrame(kept, key, int64(pl.fExt-pl.srExt)) {
		if !pl.started {
			pl.started = true
		}
		pl.delivered = true
	}
}

func (pl *pipeline) pluckNals() [][]byte {
	n := pl.fnts
	pl.fnts = nil
	return n
}

func (f *fuState) reset() {
	f.cur, f.active = nil, false
}

// setSPS stores the configuration and flags a frame-size change.
func (pl *pipeline) setSPS(nal []byte) {
	w, h, ok := parseSPSSize(nal)
	if !ok {
		log.Printf("%s: unparsable SPS", pl.name)
		return
	}
	// Once we have sent frames on this recorder connection, a size change
	// means the connection must restart. The new size is applied immediately
	// so the H sent next reports it.
	if pl.started && pl.dimsValid && (w != pl.width || h != pl.height) {
		pl.cfgChanged = true
	}
	pl.dimsValid = true
	pl.width, pl.height = w, h
	pl.sps = append([]byte(nil), nal...)
}

// sendFrame emits H/C as needed then the F message; reports whether sent.
func (pl *pipeline) sendFrame(nals [][]byte, key bool, pts int64) bool {
	if !pl.dimsValid || pl.sps == nil || pl.pps == nil || !pl.srSeen {
		return false
	}
	g := pl.sink.generation()
	newConn := pl.sentGen != g
	if newConn {
		h := fmt.Sprintf(`{"camera":"%s","epoch":%d,"width":%d,"height":%d}`, pl.name, pl.epoch, pl.width, pl.height)
		pl.sink.enqueue('H', []byte(h), false, true)
	}
	if newConn || !bytes.Equal(pl.sps, pl.lastSPS) || !bytes.Equal(pl.pps, pl.lastPPS) {
		c := make([]byte, 0, 4+len(pl.sps)+len(pl.pps))
		var t [2]byte
		binary.BigEndian.PutUint16(t[:], uint16(len(pl.sps)))
		c = append(c, t[:]...)
		c = append(c, pl.sps...)
		binary.BigEndian.PutUint16(t[:], uint16(len(pl.pps)))
		c = append(c, t[:]...)
		c = append(c, pl.pps...)
		pl.sink.enqueue('C', c, false, true)
		pl.lastSPS = append([]byte(nil), pl.sps...)
		pl.lastPPS = append([]byte(nil), pl.pps...)
	}
	var b bytes.Buffer
	var t8 [8]byte
	var flags byte
	if key {
		flags = 1
	}
	b.WriteByte(flags)
	binary.BigEndian.PutUint64(t8[:], uint64(pts))
	b.Write(t8[:])
	var t4 [4]byte
	for _, n := range nals {
		binary.BigEndian.PutUint32(t4[:], uint32(len(n)))
		b.Write(t4[:])
		b.Write(n)
	}
	pl.sink.enqueue('F', b.Bytes(), key, false)
	if newConn {
		pl.sentGen = g
	}
	return true
}
