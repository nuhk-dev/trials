package main

import (
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
)

const statusInsufficientStorage = 507

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/policy":
		if r.Method != http.MethodPut {
			writeMethodNotAllowed(w)
			return
		}
		s.handlePutPolicy(w, r)
	case p == "/hold":
		if r.Method != http.MethodPut {
			writeMethodNotAllowed(w)
			return
		}
		s.handlePutHold(w, r)
	case p == "/holds":
		if r.Method != http.MethodGet {
			writeMethodNotAllowed(w)
			return
		}
		s.handleGetHolds(w)
	case p == "/status":
		if r.Method != http.MethodGet {
			writeMethodNotAllowed(w)
			return
		}
		s.handleStatus(w)
	case strings.HasPrefix(p, "/hold/"):
		rest := p[len("/hold/"):]
		if rest == "" || strings.Contains(rest, "/") {
			writeNotFound(w)
			return
		}
		if r.Method != http.MethodDelete {
			writeMethodNotAllowed(w)
			return
		}
		s.handleDeleteHold(w, rest)
	default:
		writeNotFound(w)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		b = []byte(`{}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	w.Write(b)
}

type errResp struct {
	Error string `json:"error"`
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, errResp{Error: msg})
}

func writeMethodNotAllowed(w http.ResponseWriter) {
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}

func writeNotFound(w http.ResponseWriter) {
	writeError(w, http.StatusNotFound, "not found")
}

func writeBadRequest(w http.ResponseWriter) {
	writeError(w, http.StatusBadRequest, "malformed")
}

func writeStoreError(w http.ResponseWriter, err error) {
	if isNoSpace(err) {
		writeError(w, statusInsufficientStorage, "state disk full")
		return
	}
	writeError(w, http.StatusInternalServerError, "cannot store state")
}

func decodeJSON(r *http.Request, v any) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil || len(body) > maxBodyBytes {
		return false
	}
	return json.Unmarshal(body, v) == nil
}

type camReq struct {
	Min *int64 `json:"min"`
	Max *int64 `json:"max"`
}

type policyReq struct {
	Reserve *int64              `json:"reserve"`
	Cameras *map[string]*camReq `json:"cameras"`
}

func (s *Service) handlePutPolicy(w http.ResponseWriter, r *http.Request) {
	var req policyReq
	if !decodeJSON(r, &req) {
		writeBadRequest(w)
		return
	}
	if req.Reserve == nil || *req.Reserve < 0 || req.Cameras == nil {
		writeBadRequest(w)
		return
	}
	m := *req.Cameras
	if _, ok := m["*"]; !ok {
		writeBadRequest(w)
		return
	}
	cams := make(map[string]camPolicy, len(m))
	for k, v := range m {
		if k != "*" && !validName(k) {
			writeBadRequest(w)
			return
		}
		if v == nil || v.Min == nil || v.Max == nil {
			writeBadRequest(w)
			return
		}
		if *v.Min < 0 || *v.Max < *v.Min {
			writeBadRequest(w)
			return
		}
		cams[k] = camPolicy{min: *v.Min, max: *v.Max}
	}
	pol := &Policy{reserve: *req.Reserve, cameras: cams}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.damaged {
		writeError(w, http.StatusServiceUnavailable, "records damaged")
		return
	}
	old := s.policy
	s.policy = pol
	if err := s.saveLocked(); err != nil {
		s.policy = old
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct{}{})
}

type holdReq struct {
	ID     *string `json:"id"`
	Camera *string `json:"camera"`
	From   *int64  `json:"from"`
	To     *int64  `json:"to"`
}

func (s *Service) handlePutHold(w http.ResponseWriter, r *http.Request) {
	var req holdReq
	if !decodeJSON(r, &req) {
		writeBadRequest(w)
		return
	}
	if req.ID == nil || req.Camera == nil || req.From == nil || req.To == nil {
		writeBadRequest(w)
		return
	}
	if !validName(*req.ID) || !validName(*req.Camera) {
		writeBadRequest(w)
		return
	}
	if *req.From < 0 || *req.To <= *req.From {
		writeBadRequest(w)
		return
	}
	h := Hold{ID: *req.ID, Camera: *req.Camera, From: *req.From, To: *req.To}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.damaged {
		writeError(w, http.StatusServiceUnavailable, "records damaged")
		return
	}
	if ex, ok := s.holds[h.ID]; ok {
		if ex == h {
			writeJSON(w, http.StatusOK, struct{}{})
		} else {
			writeError(w, http.StatusConflict, "id conflict")
		}
		return
	}
	oldIdx := s.holdIdx
	s.holds[h.ID] = h
	s.holdIdx = buildHoldIndex(s.holds)
	if err := s.saveLocked(); err != nil {
		delete(s.holds, h.ID)
		s.holdIdx = oldIdx
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct{}{})
}

func (s *Service) handleDeleteHold(w http.ResponseWriter, id string) {
	if !validName(id) {
		writeNotFound(w)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.damaged {
		writeError(w, http.StatusServiceUnavailable, "records damaged")
		return
	}
	ex, ok := s.holds[id]
	if !ok {
		writeNotFound(w)
		return
	}
	oldIdx := s.holdIdx
	delete(s.holds, id)
	s.holdIdx = buildHoldIndex(s.holds)
	if err := s.saveLocked(); err != nil {
		s.holds[id] = ex
		s.holdIdx = oldIdx
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct{}{})
}

type holdJSON struct {
	ID     string `json:"id"`
	Camera string `json:"camera"`
	From   int64  `json:"from"`
	To     int64  `json:"to"`
}

type holdsResp struct {
	Holds []holdJSON `json:"holds"`
}

func (s *Service) handleGetHolds(w http.ResponseWriter) {
	s.mu.Lock()
	holds := make([]holdJSON, 0, len(s.holds))
	for _, h := range s.holds {
		holds = append(holds, holdJSON{ID: h.ID, Camera: h.Camera, From: h.From, To: h.To})
	}
	s.mu.Unlock()
	sort.Slice(holds, func(i, j int) bool { return holds[i].ID < holds[j].ID })
	writeJSON(w, http.StatusOK, holdsResp{Holds: holds})
}

type statusResp struct {
	State    string `json:"state"`
	Free     uint64 `json:"free"`
	Segments int    `json:"segments"`
	Bytes    int64  `json:"bytes"`
	Held     int    `json:"held"`
}

func (s *Service) handleStatus(w http.ResponseWriter) {
	snap := s.snapshotForStatus()

	s.mu.Lock()
	healthy := s.healthy
	pol := s.policy
	s.mu.Unlock()

	state := "stopped"
	if healthy && pol != nil {
		if snap.free < uint64(pol.reserve) {
			state = "short"
		} else {
			state = "ok"
		}
	}
	writeJSON(w, http.StatusOK, statusResp{
		State:    state,
		Free:     snap.free,
		Segments: snap.segments,
		Bytes:    snap.bytes,
		Held:     snap.held,
	})
}
