package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const maxSinkPending = 8 << 20 // 8 MB

// sinkQ is the queue of frames waiting for the recorder. The camera side
// pushes (never blocks); when more than 8 MB is waiting it drops frames
// until a keyframe that fits.
type sinkQ struct {
	mu       sync.Mutex
	cv       *sync.Cond
	items    []outFrame
	idx      int
	closed   bool
	pending  atomic.Int64
	dropping atomic.Bool
}

func newSinkQ() *sinkQ {
	q := &sinkQ{}
	q.cv = sync.NewCond(&q.mu)
	return q
}

func (q *sinkQ) push(f outFrame) {
	if q.dropping.Load() {
		if !(f.key && q.pending.Load() <= maxSinkPending) {
			return
		}
		q.dropping.Store(false)
	}
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	q.items = append(q.items, f)
	q.pending.Add(int64(f.size))
	if q.pending.Load() > maxSinkPending {
		q.dropping.Store(true)
	}
	q.mu.Unlock()
	q.cv.Signal()
}

func (q *sinkQ) pop() (outFrame, bool) {
	q.mu.Lock()
	for len(q.items) == q.idx && !q.closed {
		q.cv.Wait()
	}
	if len(q.items) == q.idx {
		q.mu.Unlock()
		return outFrame{}, false
	}
	f := q.items[q.idx]
	q.items[q.idx] = outFrame{}
	q.idx++
	if q.idx == len(q.items) {
		q.items = q.items[:0]
		q.idx = 0
	}
	q.mu.Unlock()
	return f, true
}

func (q *sinkQ) popNonBlock() (outFrame, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == q.idx {
		return outFrame{}, false
	}
	f := q.items[q.idx]
	q.items[q.idx] = outFrame{}
	q.idx++
	if q.idx == len(q.items) {
		q.items = q.items[:0]
		q.idx = 0
	}
	return f, true
}

func (q *sinkQ) drainAll() {
	for {
		f, ok := q.popNonBlock()
		if !ok {
			return
		}
		q.pending.Add(-int64(f.size))
	}
}

func (q *sinkQ) close() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	q.cv.Broadcast()
}

func (q *sinkQ) isClosed() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.closed
}

// sinkWriter owns the recorder TCP connection for one camera session.
// Protocol: 1 byte type, 4-byte big-endian body length, body.
// H first, then C before the first frame and on config change, then F.
type sinkWriter struct {
	camera         string
	addr           string
	q              *sinkQ
	epoch          func() int64
	frameDelivered func()

	conn   net.Conn
	bw     *bufio.Writer
	last   *cfgSnap
	cw, ch int
	open   bool
	needK  bool
	dl     time.Time // write deadline in drain mode
	drain  bool
}

func (w *sinkWriter) run() {
	for {
		f, ok := w.q.pop()
		if !ok {
			break
		}
		w.handle(f)
	}
	// session ended: send what is left, close within 1 s
	w.dl = time.Now().Add(time.Second)
	w.drain = true
	for {
		f, ok := w.q.popNonBlock()
		if !ok {
			break
		}
		w.handle(f)
	}
	w.q.drainAll()
	if w.conn != nil {
		w.conn.Close()
		w.conn = nil
	}
}

func (w *sinkWriter) handle(f outFrame) {
	defer w.q.pending.Add(-int64(f.size))
	if f.cfg == nil || f.cfg.w <= 0 || f.cfg.h <= 0 {
		return // cannot describe the stream without a valid SPS
	}
	if w.conn == nil {
		if w.drain {
			return
		}
		if !w.dial() {
			return
		}
	}
	// a frame size change closes the connection and starts a new one
	if w.open && (f.cfg.w != w.cw || f.cfg.h != w.ch) {
		w.closeConn()
		return
	}
	if w.needK {
		if !f.key {
			return // a new connection starts with H, C and a keyframe
		}
		w.needK = false
		w.writeMsg('H', w.hdrBody(f.cfg.w, f.cfg.h))
		if w.conn == nil {
			return // H failed, frame dropped, will redial
		}
		w.cw, w.ch = f.cfg.w, f.cfg.h
		w.open = true
		w.last = nil
	}
	if cfgChanged(f.cfg, w.last) {
		w.writeC(f.cfg)
		if w.conn == nil {
			return
		}
	}
	w.writeF(f)
	if w.conn != nil && w.bw.Flush() == nil {
		if w.frameDelivered != nil {
			w.frameDelivered()
		}
		w.last = f.cfg
	} else if w.conn != nil {
		w.closeConn()
	}
}

func cfgChanged(a, b *cfgSnap) bool {
	if a == b {
		return false
	}
	if a == nil || b == nil {
		return true
	}
	return !bytes.Equal(a.sps, b.sps) || !bytes.Equal(a.pps, b.pps)
}

func (w *sinkWriter) dial() bool {
	for {
		c, err := net.DialTimeout("tcp", w.addr, 2*time.Second)
		if err == nil {
			w.conn = c
			w.bw = bufio.NewWriterSize(c, 1<<16)
			w.open = false
			w.needK = true
			w.last = nil
			return true
		}
		// recorder gone: drop queued frames, retry every second
		w.q.drainAll()
		if w.drain || w.q.isClosed() {
			return false
		}
		time.Sleep(time.Second)
	}
}

func (w *sinkWriter) closeConn() {
	if w.conn != nil {
		w.conn.Close()
		w.conn = nil
		w.bw = nil
	}
	w.open = false
}

// helloMsg is the H body. Field order: camera, epoch, width, height.
type helloMsg struct {
	Camera string `json:"camera"`
	Epoch  int64  `json:"epoch"`
	Width  int    `json:"width"`
	Height int    `json:"height"`
}

func (w *sinkWriter) hdrBody(width, height int) []byte {
	b, err := json.Marshal(helloMsg{Camera: w.camera, Epoch: w.epoch(), Width: width, Height: height})
	if err != nil {
		return nil
	}
	return b
}

func (w *sinkWriter) writeMsg(t byte, body []byte) {
	if w.conn == nil {
		return
	}
	if w.drain {
		w.conn.SetWriteDeadline(w.dl)
	}
	// header and body must go through the same buffer: writing the header
	// straight to the connection interleaves it with buffered bodies.
	var hdr [5]byte
	hdr[0] = t
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(body)))
	if _, err := w.bw.Write(hdr[:]); err != nil {
		w.closeConn()
		return
	}
	if _, err := w.bw.Write(body); err != nil {
		w.closeConn()
		return
	}
}

func (w *sinkWriter) writeC(cfg *cfgSnap) {
	body := make([]byte, 0, 4+len(cfg.sps)+len(cfg.pps))
	var t [2]byte
	binary.BigEndian.PutUint16(t[:], uint16(len(cfg.sps)))
	body = append(body, t[:]...)
	body = append(body, cfg.sps...)
	binary.BigEndian.PutUint16(t[:], uint16(len(cfg.pps)))
	body = append(body, t[:]...)
	body = append(body, cfg.pps...)
	w.writeMsg('C', body)
}

func (w *sinkWriter) writeF(f outFrame) {
	flags := byte(0)
	if f.key {
		flags |= 1
	}
	body := make([]byte, 0, f.size)
	body = append(body, flags)
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], f.pts)
	body = append(body, t[:]...)
	for _, n := range f.nals {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(n)))
		body = append(body, l[:]...)
		body = append(body, n...)
	}
	w.writeMsg('F', body)
}

func sinkLog(camera string, format string, args ...any) {
	log.Printf("["+camera+"] "+format, args...)
}
