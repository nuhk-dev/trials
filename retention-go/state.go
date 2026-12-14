package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

var (
	ErrCorrupted = errors.New("state records damaged")
	ErrDiskFull  = errors.New("state disk full")
	ErrConflict  = errors.New("hold id conflict")
	ErrNotFound  = errors.New("not found")
)

var (
	// camera and hold ids share the same shape
	nameRe    = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	segNameRe = regexp.MustCompile(`^([0-9]{13})-([1-9][0-9]{0,4})\.mp4$`)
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

// Numeric fields are raw JSON: an int64 is required, so quoted numbers
// ("10"), floats (1.5) and out-of-range values are all rejected.
type wireLimits struct {
	Min json.RawMessage `json:"min"`
	Max json.RawMessage `json:"max"`
}

type wirePolicy struct {
	Reserve json.RawMessage        `json:"reserve"`
	Cameras map[string]*wireLimits `json:"cameras"`
}

type wireHold struct {
	ID     *string         `json:"id"`
	Camera *string         `json:"camera"`
	From   json.RawMessage `json:"from"`
	To     json.RawMessage `json:"to"`
}

type wireState struct {
	Policy *wirePolicy `json:"policy"`
	Holds  []wireHold  `json:"holds"`
}

var errBad = errors.New("bad record")

func decodeJSON(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

// num parses raw JSON as a plain int64: "10", 1.5, null, 1e3 and huge values
// all fail.
func num(raw json.RawMessage) (int64, error) {
	if len(raw) == 0 {
		return 0, errBad
	}
	return strconv.ParseInt(string(raw), 10, 64)
}

func convertPolicy(wp *wirePolicy) (*Policy, error) {
	if wp == nil {
		return nil, nil
	}
	if wp.Cameras == nil {
		return nil, errBad
	}
	res, err := num(wp.Reserve)
	if err != nil || res < 0 {
		return nil, errBad
	}
	p := &Policy{Reserve: res, Cameras: make(map[string]Limits, len(wp.Cameras))}
	star := false
	for k, v := range wp.Cameras {
		if k == "*" {
			star = true
		} else if !nameRe.MatchString(k) {
			return nil, errBad
		}
		if v == nil {
			return nil, errBad
		}
		mn, e1 := num(v.Min)
		mx, e2 := num(v.Max)
		if e1 != nil || e2 != nil || mn < 0 || mx < mn {
			return nil, errBad
		}
		p.Cameras[k] = Limits{Min: mn, Max: mx}
	}
	if !star {
		return nil, errBad
	}
	return p, nil
}

func decodePolicy(r io.Reader) (*Policy, error) {
	var wp wirePolicy
	if err := decodeJSON(r, &wp); err != nil {
		return nil, err
	}
	return convertPolicy(&wp)
}

func convertHold(wh *wireHold) (Hold, error) {
	var h Hold
	if wh.ID == nil || wh.Camera == nil {
		return h, errBad
	}
	h.ID = *wh.ID
	h.Camera = *wh.Camera
	if !nameRe.MatchString(h.ID) || !nameRe.MatchString(h.Camera) {
		return h, errBad
	}
	f, e1 := num(wh.From)
	t, e2 := num(wh.To)
	if e1 != nil || e2 != nil || f < 0 || t < 0 || f >= t {
		return h, errBad
	}
	h.From = f
	h.To = t
	return h, nil
}

func decodeHold(r io.Reader) (Hold, error) {
	var wh wireHold
	if err := decodeJSON(r, &wh); err != nil {
		return Hold{}, err
	}
	return convertHold(&wh)
}

// Store keeps the policy and holds in one file, with a SHA-256 trailer so any
// changed byte, missing end or emptied file is detected as damage.
type Store struct {
	mu        sync.Mutex
	dir       string
	path      string
	corrupted bool
	policy    *Policy
	holds     map[string]*Hold
}

func NewStore(dir string) *Store {
	return &Store{dir: dir, path: filepath.Join(dir, "state.json"), holds: map[string]*Hold{}}
}

// persist is a seam so tests can simulate a full state disk.
var persist = persistDurably

// persistDurably makes the bytes durable (file fsync, rename, dir fsync)
// before returning success, so a answered change survives a power cut.
func persistDurably(dir, path string, data []byte) error {
	f, err := os.CreateTemp(dir, "state-tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (s *Store) Load() {
	s.mu.Lock()
	defer s.mu.Unlock()
	// clean temp files a power cut may have left behind
	if ents, err := os.ReadDir(s.dir); err == nil {
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), "state-tmp-") {
				os.Remove(filepath.Join(s.dir, e.Name()))
			}
		}
	}
	data, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return // fresh start: no policy yet
	}
	if err != nil {
		s.corrupted = true
		return
	}
	pol, holds, ok := parseStateBytes(data)
	if !ok {
		s.corrupted = true
		return
	}
	s.policy = pol
	for i := range holds {
		h := holds[i]
		s.holds[h.ID] = &h
	}
}

func parseStateBytes(data []byte) (*Policy, []Hold, bool) {
	i := bytes.LastIndexByte(data, '\n')
	if i <= 0 {
		return nil, nil, false
	}
	payload := data[:i]
	sum := sha256.Sum256(payload)
	if string(data[i+1:]) != hex.EncodeToString(sum[:]) {
		return nil, nil, false
	}
	var ws wireState
	if decodeJSON(bytes.NewReader(payload), &ws) != nil {
		return nil, nil, false
	}
	pol, err := convertPolicy(ws.Policy)
	if err != nil {
		return nil, nil, false
	}
	holds := make([]Hold, 0, len(ws.Holds))
	seen := map[string]bool{}
	for j := range ws.Holds {
		h, err := convertHold(&ws.Holds[j])
		if err != nil || seen[h.ID] {
			return nil, nil, false
		}
		seen[h.ID] = true
		holds = append(holds, h)
	}
	return pol, holds, true
}

func (s *Store) saveLocked() error {
	data, err := s.marshalLocked()
	if err != nil {
		return err
	}
	if err := persist(s.dir, s.path, data); err != nil {
		if errors.Is(err, syscall.ENOSPC) {
			return ErrDiskFull
		}
		return err
	}
	return nil
}

func (s *Store) marshalLocked() ([]byte, error) {
	type outState struct {
		Policy *Policy `json:"policy"`
		Holds  []Hold  `json:"holds"`
	}
	ids := make([]string, 0, len(s.holds))
	for id := range s.holds {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var out outState
	out.Policy = s.policy
	for _, id := range ids {
		out.Holds = append(out.Holds, *s.holds[id])
	}
	payload, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(payload)
	outBytes := append(payload, '\n')
	outBytes = append(outBytes, hex.EncodeToString(sum[:])...)
	return outBytes, nil
}

func (s *Store) SetPolicy(p *Policy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.corrupted {
		return ErrCorrupted
	}
	old := s.policy
	s.policy = p
	if err := s.saveLocked(); err != nil {
		s.policy = old
		return err
	}
	return nil
}

func (s *Store) PutHold(h Hold) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.corrupted {
		return ErrCorrupted
	}
	if ex, ok := s.holds[h.ID]; ok {
		if *ex == h {
			return nil
		}
		return ErrConflict
	}
	s.holds[h.ID] = &h
	if err := s.saveLocked(); err != nil {
		delete(s.holds, h.ID)
		return err
	}
	return nil
}

func (s *Store) DeleteHold(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.corrupted {
		return ErrCorrupted
	}
	ex, ok := s.holds[id]
	if !ok {
		return ErrNotFound
	}
	old := *ex
	delete(s.holds, id)
	if err := s.saveLocked(); err != nil {
		s.holds[id] = &old
		return err
	}
	return nil
}

// overlapsLocked reports whether any current hold covers [start, end) on
// camera. Callers must hold s.mu, which makes the check and the file removal
// that follows it atomic against PutHold: once PUT /hold answers 200 (its
// write is durable under this lock), every later removal sees the hold.
func (s *Store) overlapsLocked(camera string, start, end int64) bool {
	for _, h := range s.holds {
		if h.Camera == camera && start < h.To && h.From < end {
			return true
		}
	}
	return false
}

// Snapshot returns the (immutable) policy and holds grouped by camera.
func (s *Store) Snapshot() (*Policy, map[string][][2]int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	byCam := map[string][][2]int64{}
	for _, h := range s.holds {
		byCam[h.Camera] = append(byCam[h.Camera], [2]int64{h.From, h.To})
	}
	return s.policy, byCam
}

func (s *Store) HoldsList() []Hold {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Hold, 0, len(s.holds))
	for _, h := range s.holds {
		out = append(out, *h)
	}
	slices.SortFunc(out, func(a, b Hold) int { return strings.Compare(a.ID, b.ID) })
	return out
}

func (s *Store) Corrupted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.corrupted
}
