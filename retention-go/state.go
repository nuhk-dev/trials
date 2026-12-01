package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"syscall"
)

var (
	cameraRe = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	idRe     = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
)

var magic = []byte("NUHKRT01")

const (
	maxRecordSize = 64 << 20
	policyFile    = "policy.bin"
	holdsFile     = "holds.bin"
)

// A record is: magic[8] | payload length[8, big endian] | payload | SHA-256[32].
// The exact length and hash make a changed byte, a truncated end or an
// emptied file detectable.
func encodeRecord(payload []byte) []byte {
	sum := sha256.Sum256(payload)
	out := make([]byte, 16+len(payload)+sha256.Size)
	copy(out[:8], magic)
	binary.BigEndian.PutUint64(out[8:16], uint64(len(payload)))
	copy(out[16:], payload)
	copy(out[16+len(payload):], sum[:])
	return out
}

func decodeRecord(data []byte) ([]byte, bool) {
	const header = 16
	if len(data) < header+sha256.Size {
		return nil, false
	}
	if !bytes.Equal(data[:8], magic) {
		return nil, false
	}
	n := binary.BigEndian.Uint64(data[8:header])
	if n > uint64(maxRecordSize) {
		return nil, false
	}
	if uint64(len(data)) != uint64(header)+n+uint64(sha256.Size) {
		return nil, false
	}
	payload := data[header : header+int(n)]
	sum := sha256.Sum256(payload)
	if !bytes.Equal(sum[:], data[header+int(n):]) {
		return nil, false
	}
	return payload, true
}

const (
	recAbsent = iota
	recOK
	recDamaged
)

func readRecord(path string) ([]byte, int) {
	st, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, recAbsent
		}
		return nil, recDamaged
	}
	if !st.Mode().IsRegular() {
		return nil, recDamaged
	}
	if st.Size() > int64(maxRecordSize+48) {
		return nil, recDamaged
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, recDamaged
	}
	payload, ok := decodeRecord(data)
	if !ok {
		return nil, recDamaged
	}
	return payload, recOK
}

type storedCameraRule struct {
	Min int64 `json:"min"`
	Max int64 `json:"max"`
}

type storedPolicy struct {
	Reserve int64                       `json:"reserve"`
	Cameras map[string]storedCameraRule `json:"cameras"`
}

type storedHold struct {
	ID     string `json:"id"`
	Camera string `json:"camera"`
	From   int64  `json:"from"`
	To     int64  `json:"to"`
}

type storedHolds struct {
	Holds []storedHold `json:"holds"`
}

func parsePolicyPayload(p []byte) (*Policy, bool) {
	var sp storedPolicy
	if err := json.Unmarshal(p, &sp); err != nil {
		return nil, false
	}
	if sp.Reserve < 0 || sp.Cameras == nil {
		return nil, false
	}
	if _, ok := sp.Cameras["*"]; !ok {
		return nil, false
	}
	pol := &Policy{
		Reserve: sp.Reserve,
		Cameras: make(map[string]CameraRule, len(sp.Cameras)),
	}
	for name, r := range sp.Cameras {
		if name != "*" && !cameraRe.MatchString(name) {
			return nil, false
		}
		if r.Min < 0 || r.Max < r.Min {
			return nil, false
		}
		pol.Cameras[name] = CameraRule{Min: r.Min, Max: r.Max}
	}
	return pol, true
}

func parseHoldsPayload(p []byte) (map[string]Hold, bool) {
	var sh storedHolds
	if err := json.Unmarshal(p, &sh); err != nil {
		return nil, false
	}
	out := make(map[string]Hold, len(sh.Holds))
	for _, h := range sh.Holds {
		if !idRe.MatchString(h.ID) {
			return nil, false
		}
		if !cameraRe.MatchString(h.Camera) {
			return nil, false
		}
		if h.From < 0 || h.To <= h.From {
			return nil, false
		}
		if _, dup := out[h.ID]; dup {
			return nil, false
		}
		out[h.ID] = Hold{ID: h.ID, Camera: h.Camera, From: h.From, To: h.To}
	}
	return out, true
}

func (s *Service) loadState() {
	if s.stateDir == "" {
		return
	}
	_ = os.MkdirAll(s.stateDir, 0700)
	// An interrupted write can leave only these two names behind.
	_ = os.Remove(filepath.Join(s.stateDir, "."+policyFile+".tmp"))
	_ = os.Remove(filepath.Join(s.stateDir, "."+holdsFile+".tmp"))

	if pp, state := readRecord(filepath.Join(s.stateDir, policyFile)); state == recDamaged {
		s.damaged = true
	} else if state == recOK {
		if pol, ok := parsePolicyPayload(pp); !ok {
			s.damaged = true
		} else {
			s.policy = pol
			s.policySet = true
		}
	}

	if hp, state := readRecord(filepath.Join(s.stateDir, holdsFile)); state == recDamaged {
		s.damaged = true
	} else if state == recOK {
		if hs, ok := parseHoldsPayload(hp); !ok {
			s.damaged = true
		} else {
			s.holds = hs
		}
	}
}

func (s *Service) persistPolicy(p *Policy) error {
	sp := storedPolicy{
		Reserve: p.Reserve,
		Cameras: make(map[string]storedCameraRule, len(p.Cameras)),
	}
	for name, r := range p.Cameras {
		sp.Cameras[name] = storedCameraRule{Min: r.Min, Max: r.Max}
	}
	payload, err := json.Marshal(sp)
	if err != nil {
		return err
	}
	return writeAtomic(s.stateDir, policyFile, encodeRecord(payload))
}

func (s *Service) persistHolds(h map[string]Hold) error {
	list := make([]storedHold, 0, len(h))
	for _, v := range h {
		list = append(list, storedHold{ID: v.ID, Camera: v.Camera, From: v.From, To: v.To})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	payload, err := json.Marshal(storedHolds{Holds: list})
	if err != nil {
		return err
	}
	return writeAtomic(s.stateDir, holdsFile, encodeRecord(payload))
}

// writeAtomic forces the new record to disk before it becomes visible under
// its real name, then forces the directory entry too, so an answered change
// survives a power cut.
func writeAtomic(dir, name string, data []byte) error {
	if dir == "" {
		return errors.New("state dir not configured")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+name+".tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Sync()
	}
	cerr := f.Close()
	if werr != nil {
		os.Remove(tmp)
		return werr
	}
	if cerr != nil {
		os.Remove(tmp)
		return cerr
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		os.Remove(tmp)
		return err
	}
	df, err := os.Open(dir)
	if err != nil {
		return err
	}
	derr := df.Sync()
	df.Close()
	if derr != nil && !errors.Is(derr, syscall.EINVAL) && !errors.Is(derr, syscall.ENOTSUP) {
		return derr
	}
	return nil
}

func isNoSpace(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}
