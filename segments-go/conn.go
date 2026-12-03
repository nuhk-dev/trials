package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"log"
	"net"
	"path/filepath"
	"strconv"
	"sync"
)

const (
	maxBody     = 4 << 20
	splitKey    = 2 * 90000  // keyframe at least 2 s after segment start
	splitAny    = 60 * 90000 // any frame at least 60 s after segment start
	maxGap      = 5 * 90000  // PTS jump that breaks the timeline
	defaultDur  = 3600
	keepBufSize = 1 << 20
)

var (
	camMu sync.Mutex
	cams  = map[string]*camConn{}
)

type camConn struct {
	conn net.Conn
	done chan struct{}

	hello         bool
	camera        string
	epoch         uint64
	width, height int
	dir           string

	hasCfg   bool
	sps, pps []byte

	// timeline
	hasPrev bool
	prevPTS uint64
	lastDur uint64 // duration of the frame before the latest one; 0 if none

	seg *segWriter

	// frame waiting for its successor to learn its duration
	pend     bool
	pendPTS  uint64
	pendKey  bool
	pendData []byte

	rbuf, pbuf []byte
}

func register(c *camConn) {
	camMu.Lock()
	old := cams[c.camera]
	cams[c.camera] = c
	camMu.Unlock()
	if old != nil {
		old.conn.Close()
		<-old.done
	}
}

func unregister(c *camConn) {
	camMu.Lock()
	if cams[c.camera] == c {
		delete(cams, c.camera)
	}
	camMu.Unlock()
}

func handle(nc net.Conn) {
	c := &camConn{conn: nc, done: make(chan struct{})}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("connection panic: %v", r)
		}
		c.cleanup()
	}()
	br := bufio.NewReaderSize(nc, 64<<10)
	var hdr [5]byte
	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		typ := hdr[0]
		n := binary.BigEndian.Uint32(hdr[1:])
		if n > maxBody {
			return
		}
		if typ != 'H' && typ != 'C' && typ != 'F' {
			return
		}
		body, err := c.readBody(br, int(n))
		if err != nil {
			return
		}
		ok := false
		switch {
		case !c.hello:
			ok = typ == 'H' && c.onHello(body)
		case typ == 'C':
			ok = c.onConfig(body)
		case typ == 'F':
			ok = c.onFrame(body)
		}
		if !ok {
			return
		}
		if cap(c.rbuf) > keepBufSize {
			c.rbuf = nil
		}
	}
}

func (c *camConn) cleanup() {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("cleanup panic: %v", r)
		}
		if c.hello {
			unregister(c)
		}
		c.conn.Close()
		close(c.done)
	}()
	c.endTimeline()
}

func (c *camConn) readBody(r io.Reader, n int) ([]byte, error) {
	if cap(c.rbuf) < n {
		c.rbuf = make([]byte, n)
	}
	b := c.rbuf[:n]
	_, err := io.ReadFull(r, b)
	return b, err
}

func validCamera(s string) bool {
	if len(s) < 1 || len(s) > 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
			return false
		}
	}
	return true
}

func parseUint(raw json.RawMessage) (uint64, bool) {
	s := string(bytes.TrimSpace(raw))
	if len(s) == 0 || len(s) > 19 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(s, 10, 64)
	return v, err == nil
}

func (c *camConn) onHello(body []byte) bool {
	var h struct {
		Camera json.RawMessage `json:"camera"`
		Epoch  json.RawMessage `json:"epoch"`
		Width  json.RawMessage `json:"width"`
		Height json.RawMessage `json:"height"`
	}
	if json.Unmarshal(body, &h) != nil {
		return false
	}
	var cam string
	if len(h.Camera) == 0 || json.Unmarshal(h.Camera, &cam) != nil || !validCamera(cam) {
		return false
	}
	epoch, ok := parseUint(h.Epoch)
	if !ok || epoch > 1<<62 {
		return false
	}
	w, ok := parseUint(h.Width)
	if !ok || w < 16 || w > 8192 {
		return false
	}
	ht, ok := parseUint(h.Height)
	if !ok || ht < 16 || ht > 8192 {
		return false
	}
	c.camera = cam
	c.epoch = epoch
	c.width = int(w)
	c.height = int(ht)
	c.dir = filepath.Join(videoDir, cam)
	c.hello = true
	register(c)
	return true
}

func (c *camConn) onConfig(body []byte) bool {
	if len(body) < 2 {
		return false
	}
	sl := int(binary.BigEndian.Uint16(body))
	if sl == 0 || 2+sl+2 > len(body) {
		return false
	}
	sps := body[2 : 2+sl]
	pl := int(binary.BigEndian.Uint16(body[2+sl:]))
	if pl == 0 || 2+sl+2+pl != len(body) {
		return false
	}
	pps := body[4+sl:]
	if c.hasCfg && bytes.Equal(sps, c.sps) && bytes.Equal(pps, c.pps) {
		return true
	}
	// A new configuration ends the timeline and the current segment.
	c.endTimeline()
	c.sps = bytes.Clone(sps)
	c.pps = bytes.Clone(pps)
	c.hasCfg = true
	return true
}

func (c *camConn) onFrame(body []byte) bool {
	if len(body) < 9 {
		return false
	}
	flags := body[0]
	if flags&^1 != 0 {
		return false
	}
	pts := binary.BigEndian.Uint64(body[1:9])
	nals := body[9:]
	if !validNALs(nals) {
		return false
	}
	if !c.hasCfg {
		return false
	}
	key := flags&1 == 1

	if c.hasPrev && pts > c.prevPTS && pts-c.prevPTS <= maxGap {
		d := pts - c.prevPTS
		if c.pend {
			c.writePending(d)
		}
		c.lastDur = d
	} else {
		c.endTimeline()
	}
	c.hasPrev = true
	c.prevPTS = pts

	if c.seg != nil {
		rel := pts - c.seg.firstPTS
		if (key && rel >= splitKey) || rel >= splitAny {
			c.closeSeg()
		}
	}
	if c.seg == nil {
		if !key {
			return true // not recorded: a segment must start with a keyframe
		}
		w, err := openSegment(c.dir, c.epoch+pts/90, pts, c.width, c.height, c.sps, c.pps)
		if err != nil {
			log.Printf("camera %s: cannot start segment: %v", c.camera, err)
			return true
		}
		c.seg = w
	}
	// The frame waits for its successor; keep its bytes in pbuf.
	c.rbuf, c.pbuf = c.pbuf, c.rbuf
	c.pend = true
	c.pendPTS = pts
	c.pendKey = key
	c.pendData = nals
	return true
}

func (c *camConn) writePending(dur uint64) {
	c.pend = false
	data := c.pendData
	c.pendData = nil
	if cap(c.pbuf) > keepBufSize {
		c.pbuf = nil
	}
	if c.seg == nil {
		return
	}
	if err := c.seg.writeFrame(c.pendPTS, dur, c.pendKey, data); err != nil {
		log.Printf("camera %s: write failed, frame lost: %v", c.camera, err)
		c.closeSeg()
	}
}

func (c *camConn) closeSeg() {
	if c.seg != nil {
		c.seg.finalize()
		c.seg = nil
	}
}

// endTimeline flushes the waiting frame (with the previous frame's duration,
// or 3600 if it has none) and ends the current segment.
func (c *camConn) endTimeline() {
	if c.pend {
		d := c.lastDur
		if d == 0 {
			d = defaultDur
		}
		c.writePending(d)
	}
	c.closeSeg()
	c.hasPrev = false
	c.lastDur = 0
}
