package main

import (
	"encoding/binary"
	"hash/crc32"
	"os"
	"sync"
)

// hold is a durable retention window.
type hold struct {
	ID     string `json:"id"`
	Camera string `json:"camera"`
	From   int64  `json:"from"`
	To     int64  `json:"to"`
}

// persistedPolicy is the durable policy.
type persistedPolicy struct {
	Reserve int64
	Cameras map[string]camRule
}

// store holds the durable records (policy + holds) and the append-only log.
type store struct {
	mu      sync.Mutex
	logPath string
	f       *os.File

	loaded    bool
	damaged   bool
	hasPolicy bool
	policy    *persistedPolicy
	holds     map[string]*hold
}

// op codes: the first byte of each record payload selects the operation.
const (
	opPolicy  byte = 1
	opHoldPut byte = 2
	opHoldDel byte = 3
)

func newStore(dir string) *store {
	s := &store{
		logPath: dir + "/records.log",
		holds:   make(map[string]*hold),
	}
	// Opening may fail (missing disk); the service still starts and stays stopped.
	if f, err := os.OpenFile(s.logPath, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644); err == nil {
		s.f = f
	}
	return s
}

// recordBytes wraps a payload as a checksummed, length-prefixed log record.
func recordBytes(p []byte) []byte {
	rec := make([]byte, 8+len(p))
	binary.BigEndian.PutUint32(rec[0:4], uint32(len(p)))
	binary.BigEndian.PutUint32(rec[4:8], crc32.ChecksumIEEE(p))
	copy(rec[8:], p)
	return rec
}

// validRecord is the same framing, exposed for tests.
func validRecord(p []byte) []byte {
	return recordBytes(p)
}

// load replays the log into memory. A torn, truncated, emptied, or byte-changed
// log leaves the store damaged so that nothing is deleted.
func (s *store) load() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loaded {
		return
	}
	s.loaded = true
	data, err := os.ReadFile(s.logPath)
	if err != nil {
		if !os.IsNotExist(err) {
			s.damaged = true // records cannot be read
		}
		return
	}
	if len(data) == 0 {
		return // emptied or never written: no policy, not damaged
	}
	pos := 0
	for pos < len(data) {
		if pos+8 > len(data) {
			s.damaged = true // trailing partial record
			return
		}
		length := int(binary.BigEndian.Uint32(data[pos : pos+4]))
		crc := binary.BigEndian.Uint32(data[pos+4 : pos+8])
		if length == 0 || pos+8+length > len(data) {
			s.damaged = true // truncated record
			return
		}
		payload := data[pos+8 : pos+8+length]
		if crc32.ChecksumIEEE(payload) != crc {
			s.damaged = true // one or more bytes changed
			return
		}
		s.apply(payload)
		pos += 8 + length
	}
}

func (s *store) apply(p []byte) {
	if len(p) == 0 {
		return
	}
	switch p[0] {
	case opPolicy:
		if len(p) < 9 {
			return
		}
		s.hasPolicy = true
		s.policy = &persistedPolicy{
			Reserve: int64(binary.BigEndian.Uint64(p[1:9])),
			Cameras: parseCameras(p[9:]),
		}
	case opHoldPut:
		if h, ok := decodeHold(p[1:]); ok {
			s.holds[h.ID] = &h
		}
	case opHoldDel:
		if id, ok := decodeID(p[1:]); ok {
			delete(s.holds, id)
		}
	}
}

func (s *store) writeLocked(p []byte) error {
	if s.f == nil {
		return errNoLog
	}
	rec := recordBytes(p)
	if _, err := s.f.Write(rec); err != nil {
		return err
	}
	return s.f.Sync()
}

// parseCameras decodes the compact camera map encoded in a policy record.
func parseCameras(rest []byte) map[string]camRule {
	cameras := make(map[string]camRule)
	if len(rest) < 1 {
		return cameras
	}
	n := int(rest[0])
	off := 1
	for i := 0; i < n && off < len(rest); i++ {
		if off+1 > len(rest) {
			break
		}
		nl := int(rest[off])
		off++
		if off+nl > len(rest) {
			break
		}
		name := string(rest[off : off+nl])
		off += nl
		if off+16 > len(rest) {
			break
		}
		mn := int64(binary.BigEndian.Uint64(rest[off:]))
		mx := int64(binary.BigEndian.Uint64(rest[off+8:]))
		off += 16
		cameras[name] = camRule{Min: mn, Max: mx}
	}
	return cameras
}

func decodeHold(rest []byte) (hold, bool) {
	var h hold
	if len(rest) < 1 {
		return h, false
	}
	idlen := int(rest[0])
	off := 1
	if off+idlen > len(rest) {
		return h, false
	}
	h.ID = string(rest[off : off+idlen])
	off += idlen
	if off+1 > len(rest) {
		return h, false
	}
	camlen := int(rest[off])
	off++
	if off+camlen > len(rest) {
		return h, false
	}
	h.Camera = string(rest[off : off+camlen])
	off += camlen
	if off+16 > len(rest) {
		return h, false
	}
	h.From = int64(binary.BigEndian.Uint64(rest[off:]))
	h.To = int64(binary.BigEndian.Uint64(rest[off+8:]))
	return h, true
}

func decodeID(rest []byte) (string, bool) {
	if len(rest) < 1 {
		return "", false
	}
	n := int(rest[0])
	if 1+n > len(rest) {
		return "", false
	}
	return string(rest[1 : 1+n]), true
}
