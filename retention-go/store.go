package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	stateName = "retention.state"
	tmpName   = "retention.state.tmp"
	magic     = "NUHK-RETENTION-1 "
)

type Limits struct {
	Min int64 `json:"min"`
	Max int64 `json:"max"`
}

type Policy struct {
	Reserve int64             `json:"reserve"`
	Cameras map[string]Limits `json:"cameras"`
}

type Hold struct {
	ID     string `json:"id"`
	Camera string `json:"camera"`
	From   int64  `json:"from"`
	To     int64  `json:"to"`
}

type stateFile struct {
	Policy *Policy `json:"policy"`
	Holds  []Hold  `json:"holds"`
}

func validName(s string) bool {
	if len(s) < 1 || len(s) > 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

func validPolicy(p *Policy) bool {
	if p == nil || p.Reserve < 0 || p.Cameras == nil {
		return false
	}
	if _, ok := p.Cameras["*"]; !ok {
		return false
	}
	for k, l := range p.Cameras {
		if k != "*" && !validName(k) {
			return false
		}
		if l.Min < 0 || l.Max < l.Min {
			return false
		}
	}
	return true
}

func validHold(h Hold) bool {
	return validName(h.ID) && validName(h.Camera) && h.From >= 0 && h.To >= 0 && h.From < h.To
}

func sortedHolds(m map[string]Hold) []Hold {
	list := make([]Hold, 0, len(m))
	for _, h := range m {
		list = append(list, h)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	return list
}

func buildByCam(m map[string]Hold) map[string][]Hold {
	out := make(map[string][]Hold)
	for _, h := range m {
		out[h.Camera] = append(out[h.Camera], h)
	}
	return out
}

// encodeState renders the records: a header line with a SHA-256 of the
// body, then the JSON body. Any changed, missing or extra byte fails the check.
func encodeState(p *Policy, holds map[string]Hold) ([]byte, error) {
	body, err := json.Marshal(stateFile{Policy: p, Holds: sortedHolds(holds)})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	var buf bytes.Buffer
	buf.WriteString(magic)
	buf.WriteString(hex.EncodeToString(sum[:]))
	buf.WriteByte('\n')
	buf.Write(body)
	return buf.Bytes(), nil
}

func decodeState(data []byte) (*Policy, map[string]Hold, error) {
	bad := errors.New("damaged records")
	i := bytes.IndexByte(data, '\n')
	if i < 0 {
		return nil, nil, bad
	}
	hdr := string(data[:i])
	body := data[i+1:]
	if !strings.HasPrefix(hdr, magic) {
		return nil, nil, bad
	}
	sum := sha256.Sum256(body)
	if hdr[len(magic):] != hex.EncodeToString(sum[:]) {
		return nil, nil, bad
	}
	var sf stateFile
	if err := json.Unmarshal(body, &sf); err != nil {
		return nil, nil, bad
	}
	if sf.Policy != nil && !validPolicy(sf.Policy) {
		return nil, nil, bad
	}
	holds := make(map[string]Hold, len(sf.Holds))
	for _, h := range sf.Holds {
		if !validHold(h) {
			return nil, nil, bad
		}
		if _, dup := holds[h.ID]; dup {
			return nil, nil, bad
		}
		holds[h.ID] = h
	}
	return sf.Policy, holds, nil
}

func (s *Server) statePath() string { return filepath.Join(s.stateDir, stateName) }

// load reads the records at startup. A missing file means nothing was ever
// stored; anything unreadable or failing the check marks the service damaged.
func (s *Server) load() {
	s.holds = map[string]Hold{}
	s.byCam = map[string][]Hold{}
	data, err := os.ReadFile(s.statePath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		s.damaged = true
		logf("state records cannot be read: %v", err)
		return
	}
	p, holds, err := decodeState(data)
	if err != nil {
		s.damaged = true
		logf("state records are damaged; stopping all deletion")
		return
	}
	s.policy = p
	s.holds = holds
	s.byCam = buildByCam(holds)
	s.lastWritten = data
}

// verifyRecordsSaveLocked notices records changed or lost behind our back.
// The caller holds saveMu, so no save of ours is changing the file meanwhile.
// The file is read without holding mu, so slow state-disk I/O never blocks
// deletion or the API.
func (s *Server) verifyRecordsSaveLocked() {
	s.mu.Lock()
	skip := s.damaged || s.lastWritten == nil
	want := s.lastWritten
	s.mu.Unlock()
	if skip {
		return
	}
	data, err := os.ReadFile(s.statePath())
	if err != nil || !bytes.Equal(data, want) {
		s.mu.Lock()
		s.damaged = true
		s.mu.Unlock()
		logf("state records changed or unreadable; stopping all deletion")
	}
}

// checkIntegrity is the readers' check. While a save is in progress it is
// skipped (the file is legitimately changing; the saver checks it itself).
func (s *Server) checkIntegrity() {
	if !s.saveMu.TryLock() {
		return
	}
	defer s.saveMu.Unlock()
	s.verifyRecordsSaveLocked()
}

// persistSaveLocked stores the given state durably: write a temp file, fsync
// it, rename it over the records, fsync the directory. On any failure before
// the rename the old records stay intact and an error is returned. The caller
// holds saveMu but not mu.
func (s *Server) persistSaveLocked(p *Policy, holds map[string]Hold) error {
	data, err := encodeState(p, holds)
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.stateDir, tmpName)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, s.statePath()); err != nil {
		os.Remove(tmp)
		return err
	}
	// The new records are in place from here on.
	s.mu.Lock()
	s.lastWritten = data
	s.mu.Unlock()
	if d, err := os.Open(s.stateDir); err == nil {
		if err := d.Sync(); err != nil {
			logf("fsync of state directory failed: %v", err)
		}
		d.Close()
	}
	return nil
}
