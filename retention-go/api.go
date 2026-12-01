package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

type policyRequest struct {
	Reserve json.RawMessage            `json:"reserve"`
	Cameras map[string]*cameraRequest  `json:"cameras"`
}

type cameraRequest struct {
	Min json.RawMessage `json:"min"`
	Max json.RawMessage `json:"max"`
}

type holdRequest struct {
	ID     *string         `json:"id"`
	Camera *string         `json:"camera"`
	From   json.RawMessage `json:"from"`
	To     json.RawMessage `json:"to"`
}

type holdsResponse struct {
	Holds []hold `json:"holds"`
}

type statusResponse struct {
	State    string `json:"state"`
	Free     int64  `json:"free"`
	Segments int    `json:"segments"`
	Bytes    int64  `json:"bytes"`
	Held     int    `json:"held"`
}

func (s *service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == "/policy":
		if r.Method != http.MethodPut {
			writeError(w, http.StatusMethodNotAllowed)
			return
		}
		s.handlePutPolicy(w, r)
	case path == "/hold":
		if r.Method != http.MethodPut {
			writeError(w, http.StatusMethodNotAllowed)
			return
		}
		s.handlePutHold(w, r)
	case path == "/holds":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed)
			return
		}
		s.handleGetHolds(w)
	case path == "/status":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed)
			return
		}
		s.handleStatus(w)
	case strings.HasPrefix(path, "/hold/"):
		id := strings.TrimPrefix(path, "/hold/")
		if id == "" || strings.Contains(id, "/") {
			writeError(w, http.StatusNotFound)
			return
		}
		if r.Method != http.MethodDelete {
			writeError(w, http.StatusMethodNotAllowed)
			return
		}
		s.handleDeleteHold(w, id)
	default:
		writeError(w, http.StatusNotFound)
	}
}

func (s *service) handlePutPolicy(w http.ResponseWriter, r *http.Request) {
	var req policyRequest
	if !decodeStrict(w, r, &req) {
		writeError(w, http.StatusBadRequest)
		return
	}
	reserve, ok := rawInt64(req.Reserve)
	if !ok || reserve < 0 {
		writeError(w, http.StatusBadRequest)
		return
	}
	if req.Cameras == nil {
		writeError(w, http.StatusBadRequest)
		return
	}
	cams := make(map[string]cameraPolicy, len(req.Cameras))
	for name, cr := range req.Cameras {
		if name != "*" && !validSlug(name) {
			writeError(w, http.StatusBadRequest)
			return
		}
		if cr == nil {
			writeError(w, http.StatusBadRequest)
			return
		}
		mn, ok1 := rawInt64(cr.Min)
		mx, ok2 := rawInt64(cr.Max)
		if !ok1 || !ok2 || mn < 0 || mx < mn {
			writeError(w, http.StatusBadRequest)
			return
		}
		cams[name] = cameraPolicy{Min: mn, Max: mx}
	}
	if _, ok := cams["*"]; !ok {
		writeError(w, http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	if s.damaged {
		s.mu.Unlock()
		writeError(w, http.StatusServiceUnavailable)
		return
	}
	st := persistedState{
		PolicySet: true,
		Reserve:   reserve,
		Cameras:   cams,
		Holds:     cloneHolds(s.holds),
	}
	if err := s.persistLocked(st); err != nil {
		s.mu.Unlock()
		writeStoreError(w, err)
		return
	}
	s.policySet = true
	s.reserve = reserve
	s.cameras = cams
	s.gen++
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, struct{}{})
}

func (s *service) handlePutHold(w http.ResponseWriter, r *http.Request) {
	var req holdRequest
	if !decodeStrict(w, r, &req) {
		writeError(w, http.StatusBadRequest)
		return
	}
	if req.ID == nil || !validSlug(*req.ID) {
		writeError(w, http.StatusBadRequest)
		return
	}
	if req.Camera == nil || !validSlug(*req.Camera) {
		writeError(w, http.StatusBadRequest)
		return
	}
	from, ok1 := rawInt64(req.From)
	to, ok2 := rawInt64(req.To)
	if !ok1 || !ok2 || from < 0 || to <= from {
		writeError(w, http.StatusBadRequest)
		return
	}
	id := *req.ID
	camera := *req.Camera

	s.mu.Lock()
	if s.damaged {
		s.mu.Unlock()
		writeError(w, http.StatusServiceUnavailable)
		return
	}
	if existing, ok := s.holds[id]; ok {
		if existing.Camera == camera && existing.From == from && existing.To == to {
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, struct{}{})
			return
		}
		s.mu.Unlock()
		writeError(w, http.StatusConflict)
		return
	}
	newHolds := cloneHolds(s.holds)
	newHolds[id] = hold{ID: id, Camera: camera, From: from, To: to}
	st := persistedState{
		PolicySet: s.policySet,
		Reserve:   s.reserve,
		Cameras:   cloneCameras(s.cameras),
		Holds:     newHolds,
	}
	if err := s.persistLocked(st); err != nil {
		s.mu.Unlock()
		writeStoreError(w, err)
		return
	}
	s.holds = newHolds
	s.gen++
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, struct{}{})
}

func (s *service) handleDeleteHold(w http.ResponseWriter, id string) {
	if !validSlug(id) {
		writeError(w, http.StatusNotFound)
		return
	}
	s.mu.Lock()
	if s.damaged {
		s.mu.Unlock()
		writeError(w, http.StatusServiceUnavailable)
		return
	}
	if _, ok := s.holds[id]; !ok {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound)
		return
	}
	newHolds := cloneHolds(s.holds)
	delete(newHolds, id)
	st := persistedState{
		PolicySet: s.policySet,
		Reserve:   s.reserve,
		Cameras:   cloneCameras(s.cameras),
		Holds:     newHolds,
	}
	if err := s.persistLocked(st); err != nil {
		s.mu.Unlock()
		writeStoreError(w, err)
		return
	}
	s.holds = newHolds
	s.gen++
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, struct{}{})
}

func (s *service) handleGetHolds(w http.ResponseWriter) {
	s.mu.Lock()
	holds := make([]hold, 0, len(s.holds))
	for _, h := range s.holds {
		holds = append(holds, h)
	}
	s.mu.Unlock()

	sort.Slice(holds, func(i, j int) bool {
		return holds[i].ID < holds[j].ID
	})
	writeJSON(w, http.StatusOK, holdsResponse{Holds: holds})
}

func (s *service) handleStatus(w http.ResponseWriter) {
	segs, _ := s.scan(true)

	var totalBytes int64
	for _, seg := range segs {
		totalBytes += seg.Size
	}

	s.mu.Lock()
	holds := cloneHolds(s.holds)
	damaged := s.damaged
	policySet := s.policySet
	reserve := s.reserve
	s.mu.Unlock()

	byCamera := make(map[string][]hold, len(holds))
	for _, h := range holds {
		byCamera[h.Camera] = append(byCamera[h.Camera], h)
	}
	held := 0
	for _, seg := range segs {
		for _, h := range byCamera[seg.Camera] {
			if h.From < seg.End && seg.Start < h.To {
				held++
				break
			}
		}
	}

	free, ok := freeBytes(s.videoDir)
	if !ok {
		free = 0
	}
	state := "ok"
	if damaged || !policySet {
		state = "stopped"
	} else if free < reserve {
		state = "short"
	}

	writeJSON(w, http.StatusOK, statusResponse{
		State:    state,
		Free:     free,
		Segments: len(segs),
		Bytes:    totalBytes,
		Held:     held,
	})
}

func decodeStrict(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return false
	}
	return true
}

// rawInt64 accepts only an unquoted JSON integer literal.  RawMessage is used
// instead of json.Number because the latter also accepts a quoted number.
func rawInt64(raw json.RawMessage) (int64, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	b := bytes.TrimSpace(raw)
	if len(b) == 0 {
		return 0, false
	}
	c := b[0]
	if c != '-' && (c < '0' || c > '9') {
		return 0, false
	}
	v, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, code int) {
	writeJSON(w, code, struct{}{})
}
