package main

import (
	"bufio"
	"encoding/binary"
	"io"
	"log"
	"os"
	"sync"
	"time"
)

type recOff struct {
	off, size int64
}

type keyEnt struct {
	n    uint64
	hash [16]byte
}

type writeReq struct {
	op   byte
	id   string
	key  string
	data string
	hash [16]byte
	resp chan writeResp
}

type writeResp struct {
	n      uint64
	status int // 200, 404, 409, 507
}

// Store keeps the feed in one append-only log file. Everything acknowledged
// with 200 has been written and fsynced before the response goes out.
type Store struct {
	mu   sync.Mutex
	cond *sync.Cond // signalled when last increases

	f       *os.File
	goodLen int64 // file length up to the last fsynced byte
	last    uint64
	offs    []recOff // offs[i] is the record numbered i+1
	keys    map[string]keyEnt
	live    map[string]struct{}
	writeCh chan *writeReq
	done    chan struct{}
	closed  sync.Once
}

func openStore(dir string) (*Store, error) {
	path := dir + "/feed.log"
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	s := &Store{
		f:       f,
		keys:    make(map[string]keyEnt),
		live:    make(map[string]struct{}),
		writeCh: make(chan *writeReq, 4096),
		done:    make(chan struct{}),
	}
	s.cond = sync.NewCond(&s.mu)
	if err := s.recover(); err != nil {
		f.Close()
		return nil, err
	}
	go s.run()
	return s, nil
}

// recover scans the log from the start, dropping any torn or ghost tail.
func (s *Store) recover() error {
	br := bufio.NewReaderSize(s.f, 1<<20)
	off := int64(0)
	hdr := make([]byte, 4)
	for {
		if _, err := io.ReadFull(br, hdr); err != nil {
			break
		}
		bodyLen := int(binary.LittleEndian.Uint32(hdr))
		if bodyLen < minBodyLen || bodyLen > 1<<20 {
			break
		}
		rec := make([]byte, 4+bodyLen)
		copy(rec, hdr)
		if _, err := io.ReadFull(br, rec[4:]); err != nil {
			break
		}
		op, id, key, _, hash, ok := decodeRec(rec)
		if !ok {
			break
		}
		s.last++
		s.offs = append(s.offs, recOff{off, int64(4 + bodyLen)})
		s.keys[key] = keyEnt{s.last, hash}
		if op == opPut {
			s.live[id] = struct{}{}
		} else {
			delete(s.live, id)
		}
		off += int64(4 + bodyLen)
	}
	s.goodLen = off
	if st, err := s.f.Stat(); err == nil && st.Size() != off {
		if err := s.f.Truncate(off); err != nil {
			return err
		}
		if err := s.f.Sync(); err != nil {
			log.Printf("warn: dir tail sync: %v", err)
		}
	}
	// Make sure the file itself (if newly created) survives a crash.
	if err := syncDir(dirOf(s.f.Name())); err != nil {
		log.Printf("warn: dir sync: %v", err)
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func dirOf(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return p[:i]
		}
	}
	return "."
}

func (s *Store) submit(op byte, id, key, data string, hash [16]byte) writeResp {
	req := &writeReq{op: op, id: id, key: key, data: data, hash: hash, resp: make(chan writeResp, 1)}
	s.writeCh <- req
	return <-req.resp
}

func (s *Store) Close() {
	s.closed.Do(func() {
		close(s.writeCh)
		<-s.done
		s.f.Close()
	})
}

// run is the single writer. It batches queued requests and fsyncs once per
// batch, so durability does not cost one fsync per put.
func (s *Store) run() {
	defer close(s.done)
	for {
		req, ok := <-s.writeCh
		if !ok {
			return
		}
		batch := []*writeReq{req}
	drain:
		for len(batch) < 512 {
			select {
			case r, ok := <-s.writeCh:
				if !ok {
					break drain
				}
				batch = append(batch, r)
			default:
				break drain
			}
		}
		s.commit(batch)
	}
}

func (s *Store) commit(batch []*writeReq) {
	s.mu.Lock()
	defer s.mu.Unlock()

	type pend struct {
		req *writeReq
		rec []byte
		dup []*writeReq // same key and same request queued in this batch; they share n
	}
	var toWrite []pend
	// Keys claimed by records still waiting to be written in this batch:
	// s.keys only gains a key after its write is durable, so a concurrent
	// retry of the same request can slip into the same batch and must not
	// create a second change with a different n.
	claimed := make(map[string]int)
	// Live-id view as it stands partway through this batch, so a remove
	// sees puts and removes ahead of it just as it would if run one at a
	// time; the real s.live changes only after the batch is durable.
	putNow := make(map[string]bool)
	goneNow := make(map[string]bool)
	for _, r := range batch {
		if e, ok := s.keys[r.key]; ok {
			if e.hash == r.hash {
				r.resp <- writeResp{n: e.n, status: 200}
			} else {
				r.resp <- writeResp{status: 409}
			}
			continue
		}
		if i, ok := claimed[r.key]; ok {
			// Same key already waiting in this batch: a retry shares the
			// original's n, a different request is 409.
			if toWrite[i].req.hash == r.hash {
				toWrite[i].dup = append(toWrite[i].dup, r)
			} else {
				r.resp <- writeResp{status: 409}
			}
			continue
		}
		if r.op == opRemove {
			_, wasLive := s.live[r.id]
			if !putNow[r.id] && (goneNow[r.id] || !wasLive) {
				r.resp <- writeResp{status: 404} // key is not consumed
				continue
			}
			goneNow[r.id] = true
			delete(putNow, r.id)
		} else {
			putNow[r.id] = true
			delete(goneNow, r.id)
		}
		claimed[r.key] = len(toWrite)
		toWrite = append(toWrite, pend{r, encodeRec(r.op, r.id, r.key, r.data, r.hash), nil})
	}
	if len(toWrite) == 0 {
		return
	}

	var buf []byte
	for _, p := range toWrite {
		buf = append(buf, p.rec...)
	}
	_, err := s.f.WriteAt(buf, s.goodLen)
	if err == nil {
		err = s.f.Sync()
	}
	if err != nil {
		// Disk full (or any write error): roll the file back to the last
		// durable byte so nothing half-written can ever be read back.
		// Nothing is remembered, so no key is consumed.
		if terr := s.f.Truncate(s.goodLen); terr != nil {
			log.Printf("warn: truncate after write error: %v", terr)
		}
		for _, p := range toWrite {
			p.req.resp <- writeResp{status: 507}
			for _, d := range p.dup {
				d.resp <- writeResp{status: 507}
			}
		}
		return
	}

	for _, p := range toWrite {
		s.last++
		n := s.last
		s.offs = append(s.offs, recOff{s.goodLen, int64(len(p.rec))})
		s.goodLen += int64(len(p.rec))
		s.keys[p.req.key] = keyEnt{n, p.req.hash}
		if p.req.op == opPut {
			s.live[p.req.id] = struct{}{}
		} else {
			delete(s.live, p.req.id)
		}
		p.req.resp <- writeResp{n: n, status: 200}
		for _, d := range p.dup {
			d.resp <- writeResp{n: n, status: 200}
		}
	}
	s.cond.Broadcast()
}

// since returns up to limit changes numbered above n, plus the highest
// number. It waits up to wait for one to appear when there are none.
func (s *Store) since(n int64, limit int, wait time.Duration) (changes []Change, last int64, status int) {
	s.mu.Lock()
	var timer *time.Timer
	release := func() {
		s.mu.Unlock()
		if timer != nil {
			timer.Stop()
		}
	}
	deadline := time.Now().Add(wait)
	for {
		if n > int64(s.last) {
			last = int64(s.last)
			release()
			return nil, last, 410
		}
		hi := int64(s.last)
		if hi-n > int64(limit) {
			hi = n + int64(limit)
		}
		if hi > n {
			seg := make([]recOff, hi-n)
			copy(seg, s.offs[n:hi])
			last = int64(s.last)
			s.mu.Unlock() // file contents at these offsets are immutable
			if timer != nil {
				timer.Stop()
			}
			changes = make([]Change, 0, len(seg))
			for i, o := range seg {
				buf := make([]byte, o.size)
				if _, err := s.f.ReadAt(buf, o.off); err != nil {
					return nil, last, 500
				}
				op, id, _, data, _, ok := decodeRec(buf)
				if !ok {
					return nil, last, 500
				}
				ch := Change{N: uint64(n) + uint64(i) + 1, ID: id}
				if op == opPut {
					ch.Op = "put"
					d := data
					ch.Data = &d
				} else {
					ch.Op = "remove"
				}
				changes = append(changes, ch)
			}
			return changes, last, 200
		}
		if wait > 0 {
			rem := time.Until(deadline)
			if rem > 0 {
				if timer == nil {
					timer = time.AfterFunc(rem, s.wake)
				} else {
					timer.Reset(rem)
				}
				s.cond.Wait()
				continue
			}
		}
		last = int64(s.last)
		release()
		return make([]Change, 0), last, 200
	}
}

func (s *Store) wake() {
	s.mu.Lock()
	s.cond.Broadcast()
	s.mu.Unlock()
}
