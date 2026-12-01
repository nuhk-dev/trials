package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
)

// loadState reads the single durable state file.  A missing file means no
// policy has ever been stored; anything else that cannot be read and
// verified marks the service damaged, which disables all deletion.
func (s *service) loadState() {
	if s.stateDir == "" {
		s.damaged = true
		return
	}
	path := filepath.Join(s.stateDir, stateFileName)
	fi, lerr := os.Lstat(path)
	if lerr != nil {
		if !os.IsNotExist(lerr) {
			s.damaged = true
		}
		return
	}
	if !fi.Mode().IsRegular() {
		s.damaged = true
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		s.damaged = true
		return
	}
	st, ok := decodeStateFile(data)
	if !ok {
		s.damaged = true
		return
	}
	s.policySet = st.PolicySet
	s.reserve = st.Reserve
	if st.Cameras != nil {
		s.cameras = st.Cameras
	}
	if st.Holds != nil {
		s.holds = st.Holds
	}
}

// decodeStateFile verifies the whole file byte for byte.  The first line is
// the lowercase SHA-256 of everything between it and the final newline, so a
// flipped byte, a truncation or an empty file is always rejected.
func decodeStateFile(data []byte) (persistedState, bool) {
	var st persistedState
	nl := bytes.IndexByte(data, '\n')
	if nl <= 0 || len(data) < nl+2 || data[len(data)-1] != '\n' {
		return st, false
	}
	sumHex := string(data[:nl])
	if len(sumHex) != sha256.Size*2 {
		return st, false
	}
	body := data[nl+1 : len(data)-1]
	calc := sha256.Sum256(body)
	want := hex.EncodeToString(calc[:])
	if subtle.ConstantTimeCompare([]byte(sumHex), []byte(want)) != 1 {
		return st, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return persistedState{}, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return persistedState{}, false
	}
	if !validateState(st) {
		return persistedState{}, false
	}
	return st, true
}

func validateState(st persistedState) bool {
	if st.PolicySet {
		if st.Reserve < 0 || st.Cameras == nil {
			return false
		}
		if _, ok := st.Cameras["*"]; !ok {
			return false
		}
		for name, p := range st.Cameras {
			if name != "*" && !validSlug(name) {
				return false
			}
			if p.Min < 0 || p.Max < p.Min {
				return false
			}
		}
	}
	for id, h := range st.Holds {
		if !validSlug(id) || h.ID != id {
			return false
		}
		if !validSlug(h.Camera) {
			return false
		}
		if h.From < 0 || h.To <= h.From {
			return false
		}
	}
	return true
}

// persistLocked writes a complete new state atomically.  The caller holds
// s.mu.  Data is fsynced before the rename and the directory is fsynced after
// it, so a 200 answer means the change survives a power cut.  An error leaves
// both memory and the previous state file untouched.
func (s *service) persistLocked(st persistedState) error {
	if s.stateDir == "" {
		return errors.New("state directory is not configured")
	}
	if st.Cameras == nil {
		st.Cameras = map[string]cameraPolicy{}
	}
	if st.Holds == nil {
		st.Holds = map[string]hold{}
	}
	body, err := json.Marshal(st)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	var buf bytes.Buffer
	buf.Grow(len(body) + sha256.Size*2 + 2)
	buf.WriteString(hex.EncodeToString(sum[:]))
	buf.WriteByte('\n')
	buf.Write(body)
	buf.WriteByte('\n')

	tmp := filepath.Join(s.stateDir, tmpFileName)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(s.stateDir, stateFileName)); err != nil {
		os.Remove(tmp)
		return err
	}
	return syncDir(s.stateDir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	cerr := d.Close()
	if err != nil {
		// Some platforms do not support fsync on a directory.
		if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) {
			return nil
		}
		return err
	}
	return cerr
}

func writeStoreError(w http.ResponseWriter, err error) {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		writeError(w, http.StatusInsufficientStorage)
		return
	}
	writeError(w, http.StatusServiceUnavailable)
}
