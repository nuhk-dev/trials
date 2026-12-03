package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	stateFileName = "retention.state"
	stateMagic    = "NUHKRET1"
)

// Limits are seconds.
type Limits struct {
	Min int64 `json:"min"`
	Max int64 `json:"max"`
}

type Policy struct {
	Reserve int64             `json:"reserve"`
	Cameras map[string]Limits `json:"cameras"`
}

func (p *Policy) limitsFor(cam string) Limits {
	if l, ok := p.Cameras[cam]; ok {
		return l
	}
	return p.Cameras["*"]
}

type Hold struct {
	ID     string `json:"id"`
	Camera string `json:"camera"`
	From   int64  `json:"from"`
	To     int64  `json:"to"`
}

type persisted struct {
	Policy *Policy `json:"policy"`
	Holds  []Hold  `json:"holds"`
}

func sortedHolds(m map[string]Hold) []Hold {
	out := make([]Hold, 0, len(m))
	for _, h := range m {
		out = append(out, h)
	}
	slices.SortFunc(out, func(a, b Hold) int { return strings.Compare(a.ID, b.ID) })
	return out
}

func validPolicy(p *Policy) bool {
	if p.Reserve < 0 || p.Cameras == nil {
		return false
	}
	if _, ok := p.Cameras["*"]; !ok {
		return false
	}
	for k, l := range p.Cameras {
		if k != "*" && !validName(k) {
			return false
		}
		if l.Min < 0 || l.Min > l.Max {
			return false
		}
	}
	return true
}

func validHold(h Hold) bool {
	return validName(h.ID) && validName(h.Camera) && h.From >= 0 && h.From < h.To
}

// encodeState produces "MAGIC <len> <sha256hex>\n<json>". Any changed byte,
// truncation or emptying is detected on load.
func encodeState(p *Policy, holds map[string]Hold) ([]byte, error) {
	body, err := json.Marshal(persisted{Policy: p, Holds: sortedHolds(holds)})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	hdr := fmt.Sprintf("%s %d %s\n", stateMagic, len(body), hex.EncodeToString(sum[:]))
	out := make([]byte, 0, len(hdr)+len(body))
	out = append(out, hdr...)
	out = append(out, body...)
	return out, nil
}

func decodeState(data []byte) (*Policy, map[string]Hold, error) {
	nl := bytes.IndexByte(data, '\n')
	if nl < 0 {
		return nil, nil, errors.New("no header")
	}
	parts := strings.Split(string(data[:nl]), " ")
	if len(parts) != 3 || parts[0] != stateMagic {
		return nil, nil, errors.New("bad header")
	}
	n, err := strconv.Atoi(parts[1])
	if err != nil || n < 0 {
		return nil, nil, errors.New("bad length")
	}
	body := data[nl+1:]
	if len(body) != n {
		return nil, nil, errors.New("length mismatch")
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != parts[2] {
		return nil, nil, errors.New("checksum mismatch")
	}
	var st persisted
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return nil, nil, err
	}
	if st.Policy != nil && !validPolicy(st.Policy) {
		return nil, nil, errors.New("invalid policy")
	}
	holds := make(map[string]Hold, len(st.Holds))
	for _, h := range st.Holds {
		if !validHold(h) {
			return nil, nil, errors.New("invalid hold")
		}
		if _, dup := holds[h.ID]; dup {
			return nil, nil, errors.New("duplicate hold")
		}
		holds[h.ID] = h
	}
	return st.Policy, holds, nil
}

// loadState returns damaged=true if records exist but cannot be read or verified.
func loadState(dir string) (*Policy, map[string]Hold, bool, error) {
	data, err := os.ReadFile(filepath.Join(dir, stateFileName))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, map[string]Hold{}, false, nil
		}
		return nil, map[string]Hold{}, true, err
	}
	p, h, err := decodeState(data)
	if err != nil {
		return nil, map[string]Hold{}, true, err
	}
	return p, h, false, nil
}

// writeState stores data durably: temp file, fsync, rename, fsync dir.
// On failure before the rename nothing visible has changed.
func writeState(dir string, data []byte) error {
	final := filepath.Join(dir, stateFileName)
	tmp := final + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		os.Remove(tmp)
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
