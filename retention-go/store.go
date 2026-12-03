package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

const (
	recordsName = "records"
	tmpName     = "records.tmp"
	magic       = "NUHK-RETENTION-1"
)

type CamPolicy struct {
	Min int64 `json:"min"`
	Max int64 `json:"max"`
}

type Policy struct {
	Reserve int64                `json:"reserve"`
	Cameras map[string]CamPolicy `json:"cameras"`
}

type Hold struct {
	ID     string `json:"id"`
	Camera string `json:"camera"`
	From   int64  `json:"from"`
	To     int64  `json:"to"`
}

type record struct {
	Policy *Policy `json:"policy"`
	Holds  []Hold  `json:"holds"`
}

var errDamaged = errors.New("records damaged")

func sortedHolds(holds map[string]Hold) []Hold {
	out := make([]Hold, 0, len(holds))
	for _, h := range holds {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func buildByCam(holds map[string]Hold) map[string][]Hold {
	m := make(map[string][]Hold)
	for _, h := range holds {
		m[h.Camera] = append(m[h.Camera], h)
	}
	return m
}

// encodeRecord produces: "<magic> <sha256 hex of body> <body length>\n<body>".
// Any changed byte, truncation or emptying fails the check in decodeRecord.
func encodeRecord(p *Policy, holds map[string]Hold) ([]byte, error) {
	rec := record{Policy: p, Holds: sortedHolds(holds)}
	body, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	hdr := fmt.Sprintf("%s %s %d\n", magic, hex.EncodeToString(sum[:]), len(body))
	out := make([]byte, 0, len(hdr)+len(body))
	out = append(out, hdr...)
	out = append(out, body...)
	return out, nil
}

func validPolicy(p *Policy) bool {
	if p.Reserve < 0 || p.Cameras == nil {
		return false
	}
	if _, ok := p.Cameras["*"]; !ok {
		return false
	}
	for name, c := range p.Cameras {
		if name != "*" && !validID(name) {
			return false
		}
		if c.Min < 0 || c.Min > c.Max {
			return false
		}
	}
	return true
}

func validHold(h Hold) bool {
	return validID(h.ID) && validID(h.Camera) && h.From >= 0 && h.To >= 0 && h.From < h.To
}

func decodeRecord(data []byte) (*Policy, map[string]Hold, error) {
	nl := bytes.IndexByte(data, '\n')
	if nl < 0 {
		return nil, nil, errDamaged
	}
	fields := strings.Split(string(data[:nl]), " ")
	if len(fields) != 3 || fields[0] != magic {
		return nil, nil, errDamaged
	}
	n, err := strconv.Atoi(fields[2])
	if err != nil || n < 0 {
		return nil, nil, errDamaged
	}
	body := data[nl+1:]
	if len(body) != n {
		return nil, nil, errDamaged
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != fields[1] {
		return nil, nil, errDamaged
	}
	var rec record
	if err := json.Unmarshal(body, &rec); err != nil {
		return nil, nil, errDamaged
	}
	if rec.Policy != nil && !validPolicy(rec.Policy) {
		return nil, nil, errDamaged
	}
	holds := make(map[string]Hold, len(rec.Holds))
	for _, h := range rec.Holds {
		if !validHold(h) {
			return nil, nil, errDamaged
		}
		if _, dup := holds[h.ID]; dup {
			return nil, nil, errDamaged
		}
		holds[h.ID] = h
	}
	return rec.Policy, holds, nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	cerr := d.Close()
	if err == nil {
		err = cerr
	}
	return err
}

// writeRecords stores data durably: write a temporary file, fsync it, rename
// it over the records file, fsync the directory. A failure before the rename
// leaves the old records untouched.
func writeRecords(dir string, data []byte) error {
	tmp := filepath.Join(dir, tmpName)
	final := filepath.Join(dir, recordsName)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	cerr := f.Close()
	if err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// The rename has happened; the new records are in place. Force the
	// directory entry to disk; if the directory cannot be fsynced, fall back
	// to a full sync so the rename is still durable before we answer.
	if err := syncDir(dir); err != nil {
		log.Printf("sync state dir: %v; syncing everything", err)
		syscall.Sync()
	}
	return nil
}

func (s *Server) recordsPath() string {
	return filepath.Join(s.stateDir, recordsName)
}

// load reads the records at startup. Missing records = fresh start (no
// policy, so stopped). Unreadable or damaged records = damaged (stopped, 503,
// records left untouched).
func (s *Server) load() {
	data, err := os.ReadFile(s.recordsPath())
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			_ = os.MkdirAll(s.stateDir, 0o755)
			_ = os.Remove(filepath.Join(s.stateDir, tmpName))
			return
		}
		log.Printf("records cannot be read: %v", err)
		s.damaged = true
		return
	}
	pol, holds, err := decodeRecord(data)
	if err != nil {
		log.Printf("records damaged")
		s.damaged = true
		return
	}
	s.policy = pol
	s.holds = holds
	s.byCam = buildByCam(holds)
	s.lastGood = data
	_ = os.Remove(filepath.Join(s.stateDir, tmpName))
}

// checkSaved verifies the records file still holds exactly what we stored.
// Any difference marks the service damaged (sticky until restart). Must be
// called with s.saveMu held (not s.mu: the file read may be slow). Returns
// true if damaged.
func (s *Server) checkSaved() bool {
	s.mu.Lock()
	damaged := s.damaged
	s.mu.Unlock()
	if damaged {
		return true
	}
	bad := false
	data, err := os.ReadFile(s.recordsPath())
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			if s.lastGood != nil {
				bad = true
			}
		} else if errors.Is(err, fs.ErrPermission) {
			bad = true
		}
		// Other errors (e.g. too many open files) are treated as transient.
		if bad {
			log.Printf("records damaged or unreadable: %v", err)
		}
	} else if s.lastGood == nil || !bytes.Equal(data, s.lastGood) {
		log.Printf("records changed outside the service")
		bad = true
	}
	if bad {
		s.mu.Lock()
		s.damaged = true
		s.mu.Unlock()
	}
	return bad
}

// checkIntegrity is the periodic check. It never waits for a save in
// progress; it simply checks again on the next round.
func (s *Server) checkIntegrity() {
	if !s.saveMu.TryLock() {
		return
	}
	defer s.saveMu.Unlock()
	s.checkSaved()
}

// commit stores the new policy and holds, then (only on success) installs
// them in memory. Must be called with s.saveMu held and s.mu not held.
// If widen is true (a hold is being added), the new holds protect segments
// from before the disk write starts; on failure the old set is restored.
func (s *Server) commit(pol *Policy, holds map[string]Hold, widen bool) error {
	data, err := encodeRecord(pol, holds)
	if err != nil {
		return err
	}
	newByCam := buildByCam(holds)
	var oldByCam map[string][]Hold
	if widen {
		s.mu.Lock()
		oldByCam = s.byCam
		s.byCam = newByCam
		s.mu.Unlock()
	}
	if err := writeRecords(s.stateDir, data); err != nil {
		log.Printf("store records: %v", err)
		if widen {
			s.mu.Lock()
			s.byCam = oldByCam
			s.mu.Unlock()
		}
		return err
	}
	s.mu.Lock()
	s.policy = pol
	s.holds = holds
	s.byCam = newByCam
	s.mu.Unlock()
	s.lastGood = data
	return nil
}
