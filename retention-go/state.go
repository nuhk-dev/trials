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
	"syscall"
)

const (
	stateMagic    = "NUHK-STATE-1"
	stateFileName = "state.dat"
	stateTempName = ".state.tmp"
	maxStateBytes = 64 << 20
)

type diskCam struct {
	Min int64 `json:"min"`
	Max int64 `json:"max"`
}

type diskPolicy struct {
	Reserve int64              `json:"reserve"`
	Cameras map[string]diskCam `json:"cameras"`
}

type diskHold struct {
	ID     string `json:"id"`
	Camera string `json:"camera"`
	From   int64  `json:"from"`
	To     int64  `json:"to"`
}

type diskState struct {
	Version int         `json:"version"`
	Policy  *diskPolicy `json:"policy"`
	Holds   []diskHold  `json:"holds"`
}

// loadState reads the single record file. A missing file means no policy has
// been set yet; any other read failure or integrity failure means damaged.
func (s *Service) loadState() {
	path := filepath.Join(s.stateDir, stateFileName)
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		s.markDamaged()
		return
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxStateBytes {
		s.markDamaged()
		return
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		s.markDamaged()
		return
	}
	parts := bytes.Split(data, []byte("\n"))
	if len(parts) != 4 || len(parts[3]) != 0 || string(parts[0]) != stateMagic {
		s.markDamaged()
		return
	}
	body := parts[1]
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != string(parts[2]) {
		s.markDamaged()
		return
	}
	var ds diskState
	if err := json.Unmarshal(body, &ds); err != nil {
		s.markDamaged()
		return
	}
	if !validDiskState(&ds) {
		s.markDamaged()
		return
	}
	if ds.Policy != nil {
		cams := make(map[string]camPolicy, len(ds.Policy.Cameras))
		for k, v := range ds.Policy.Cameras {
			cams[k] = camPolicy{min: v.Min, max: v.Max}
		}
		s.policy = &Policy{reserve: ds.Policy.Reserve, cameras: cams}
	}
	for _, h := range ds.Holds {
		s.holds[h.ID] = Hold{ID: h.ID, Camera: h.Camera, From: h.From, To: h.To}
	}
	s.holdIdx = buildHoldIndex(s.holds)
}

func (s *Service) markDamaged() {
	s.damaged = true
	s.healthy = false
}

func validDiskState(ds *diskState) bool {
	if ds.Version != 1 {
		return false
	}
	if ds.Policy != nil {
		if ds.Policy.Reserve < 0 || ds.Policy.Cameras == nil {
			return false
		}
		if _, ok := ds.Policy.Cameras["*"]; !ok {
			return false
		}
		for k, v := range ds.Policy.Cameras {
			if k != "*" && !validName(k) {
				return false
			}
			if v.Min < 0 || v.Max < v.Min {
				return false
			}
		}
	}
	seen := make(map[string]struct{}, len(ds.Holds))
	for _, h := range ds.Holds {
		if !validName(h.ID) || !validName(h.Camera) {
			return false
		}
		if h.From < 0 || h.To <= h.From {
			return false
		}
		if _, ok := seen[h.ID]; ok {
			return false
		}
		seen[h.ID] = struct{}{}
	}
	return true
}

// saveLocked writes the whole state durably. Callers hold s.mu and roll back
// their in-memory change if this returns an error.
func (s *Service) saveLocked() error {
	ds := diskState{Version: 1}
	if s.policy != nil {
		dp := &diskPolicy{
			Reserve: s.policy.reserve,
			Cameras: make(map[string]diskCam, len(s.policy.cameras)),
		}
		for k, v := range s.policy.cameras {
			dp.Cameras[k] = diskCam{Min: v.min, Max: v.max}
		}
		ds.Policy = dp
	}
	ids := make([]string, 0, len(s.holds))
	for id := range s.holds {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	ds.Holds = make([]diskHold, 0, len(ids))
	for _, id := range ids {
		h := s.holds[id]
		ds.Holds = append(ds.Holds, diskHold{ID: h.ID, Camera: h.Camera, From: h.From, To: h.To})
	}
	body, err := json.Marshal(ds)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	header := []byte(stateMagic + "\n")
	footer := []byte("\n" + hex.EncodeToString(sum[:]) + "\n")
	return writeDurable(filepath.Join(s.stateDir, stateFileName), header, body, footer)
}

// writeDurable writes the parts to a temp file, fsyncs it, renames it into
// place, then fsyncs the directory. A 200 is only sent after this returns nil.
func writeDurable(path string, parts ...[]byte) error {
	dir := filepath.Dir(path)
	tmp := filepath.Join(dir, stateTempName)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	var werr error
	for _, p := range parts {
		if _, err := f.Write(p); err != nil {
			werr = err
			break
		}
	}
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil {
		os.Remove(tmp)
		return werr
	}
	if serr != nil {
		os.Remove(tmp)
		return serr
	}
	if cerr != nil {
		os.Remove(tmp)
		return cerr
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

func isNoSpace(err error) bool {
	return errors.Is(err, syscall.ENOSPC)
}

type holdInterval struct {
	from int64
	to   int64
}

type camIntervals struct {
	from      []int64
	prefMaxTo []int64
}

// HoldIndex answers "does any hold for this camera overlap [start,end)?" in
// O(log n). It is immutable once built.
type HoldIndex struct {
	byCam map[string]*camIntervals
}

func buildHoldIndex(holds map[string]Hold) *HoldIndex {
	idx := &HoldIndex{byCam: make(map[string]*camIntervals)}
	if len(holds) == 0 {
		return idx
	}
	tmp := make(map[string][]holdInterval)
	for _, h := range holds {
		tmp[h.Camera] = append(tmp[h.Camera], holdInterval{from: h.From, to: h.To})
	}
	for cam, arr := range tmp {
		sort.Slice(arr, func(i, j int) bool {
			if arr[i].from != arr[j].from {
				return arr[i].from < arr[j].from
			}
			return arr[i].to < arr[j].to
		})
		ci := &camIntervals{
			from:      make([]int64, len(arr)),
			prefMaxTo: make([]int64, len(arr)),
		}
		var maxTo int64
		for i := range arr {
			ci.from[i] = arr[i].from
			if i == 0 || arr[i].to > maxTo {
				maxTo = arr[i].to
			}
			ci.prefMaxTo[i] = maxTo
		}
		idx.byCam[cam] = ci
	}
	return idx
}

func (idx *HoldIndex) overlaps(cam string, start, end int64) bool {
	if idx == nil {
		return false
	}
	ci := idx.byCam[cam]
	if ci == nil || len(ci.from) == 0 {
		return false
	}
	n := sort.Search(len(ci.from), func(i int) bool {
		return ci.from[i] >= end
	})
	if n == 0 {
		return false
	}
	return ci.prefMaxTo[n-1] > start
}
