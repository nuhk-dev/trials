package main

import (
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
)

const maxBody = 4 << 20

type statusResponse struct {
	State    string `json:"state"`
	Free     uint64 `json:"free"`
	Segments int    `json:"segments"`
	Bytes    int64  `json:"bytes"`
	Held     int    `json:"held"`
}

type holdsResponse struct {
	Holds []storedHold `json:"holds"`
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == "/policy":
		if r.Method != http.MethodPut {
			methodNotAllowed(w, http.MethodPut)
			return
		}
		s.handlePolicy(w, r)
	case path == "/hold":
		if r.Method != http.MethodPut {
			methodNotAllowed(w, http.MethodPut)
			return
		}
		s.handlePutHold(w, r)
	case path == "/holds":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		s.handleGetHolds(w)
	case path == "/status":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		s.handleStatus(w)
	case strings.HasPrefix(path, "/hold/"):
		id := path[len("/hold/"):]
		if id == "" || strings.Contains(id, "/") {
			notFound(w)
			return
		}
		if r.Method != http.MethodDelete {
			methodNotAllowed(w, http.MethodDelete)
			return
		}
		s.handleDeleteHold(w, id)
	default:
		notFound(w)
	}
}

type cameraRuleRequest struct {
	Min *int64 `json:"min"`
	Max *int64 `json:"max"`
}

type policyRequest struct {
	Reserve *int64                       `json:"reserve"`
	Cameras map[string]cameraRuleRequest `json:"cameras"`
}

type holdRequest struct {
	ID     *string `json:"id"`
	Camera *string `json:"camera"`
	From   *int64  `json:"from"`
	To     *int64  `json:"to"`
}

func (s *Service) handlePolicy(w http.ResponseWriter, r *http.Request) {
	var req policyRequest
	if !readJSON(r, &req) {
		badRequest(w)
		return
	}
	if req.Reserve == nil || req.Cameras == nil || *req.Reserve < 0 {
		badRequest(w)
		return
	}
	cams := req.Cameras
	if _, ok := cams["*"]; !ok {
		badRequest(w)
		return
	}
	pol := &Policy{
		Reserve: *req.Reserve,
		Cameras: make(map[string]CameraRule, len(cams)),
	}
	for name, cr := range cams {
		if name != "*" && !cameraRe.MatchString(name) {
			badRequest(w)
			return
		}
		if cr.Min == nil || cr.Max == nil || *cr.Min < 0 || *cr.Max < *cr.Min {
			badRequest(w)
			return
		}
		pol.Cameras[name] = CameraRule{Min: *cr.Min, Max: *cr.Max}
	}

	s.mu.Lock()
	if s.damaged {
		s.mu.Unlock()
		writeJSON(w, http.StatusServiceUnavailable, struct{}{})
		return
	}
	if err := s.persistPolicy(pol); err != nil {
		s.mu.Unlock()
		writeStoreError(w, err)
		return
	}
	s.policy = pol
	s.policySet = true
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, struct{}{})
}

func (s *Service) handlePutHold(w http.ResponseWriter, r *http.Request) {
	var req holdRequest
	if !readJSON(r, &req) {
		badRequest(w)
		return
	}
	if req.ID == nil || req.Camera == nil || req.From == nil || req.To == nil {
		badRequest(w)
		return
	}
	id, camera, from, to := *req.ID, *req.Camera, *req.From, *req.To
	if !idRe.MatchString(id) {
		badRequest(w)
		return
	}
	if from < 0 || to < 0 || from >= to {
		badRequest(w)
		return
	}
	h := Hold{ID: id, Camera: camera, From: from, To: to}

	s.mu.Lock()
	if s.damaged {
		s.mu.Unlock()
		writeJSON(w, http.StatusServiceUnavailable, struct{}{})
		return
	}
	if old, exists := s.holds[id]; exists {
		s.mu.Unlock()
		if old == h {
			writeJSON(w, http.StatusOK, struct{}{})
		} else {
			writeJSON(w, http.StatusConflict, struct{}{})
		}
		return
	}
	next := make(map[string]Hold, len(s.holds)+1)
	for k, v := range s.holds {
		next[k] = v
	}
	next[id] = h
	if err := s.persistHolds(next); err != nil {
		s.mu.Unlock()
		writeStoreError(w, err)
		return
	}
	s.holds = next
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, struct{}{})
}

func (s *Service) handleDeleteHold(w http.ResponseWriter, id string) {
	s.mu.Lock()
	if s.damaged {
		s.mu.Unlock()
		writeJSON(w, http.StatusServiceUnavailable, struct{}{})
		return
	}
	if _, exists := s.holds[id]; !exists {
		s.mu.Unlock()
		notFound(w)
		return
	}
	next := make(map[string]Hold, len(s.holds))
	for k, v := range s.holds {
		if k != id {
			next[k] = v
		}
	}
	if err := s.persistHolds(next); err != nil {
		s.mu.Unlock()
		writeStoreError(w, err)
		return
	}
	s.holds = next
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, struct{}{})
}

func (s *Service) handleGetHolds(w http.ResponseWriter) {
	s.mu.Lock()
	hs := s.holds // copy-on-write map, safe after unlock
	s.mu.Unlock()

	list := make([]storedHold, 0, len(hs))
	for _, h := range hs {
		list = append(list, storedHold{ID: h.ID, Camera: h.Camera, From: h.From, To: h.To})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	writeJSON(w, http.StatusOK, holdsResponse{Holds: list})
}

func (s *Service) handleStatus(w http.ResponseWriter) {
	free, _ := diskFree(s.videoDir)

	s.mu.Lock()
	stopped := s.damaged || !s.policySet || s.policy == nil
	var reserve int64
	if s.policy != nil {
		reserve = s.policy.Reserve
	}
	s.mu.Unlock()

	state := "ok"
	if stopped {
		state = "stopped"
	} else if free < uint64(reserve) {
		state = "short"
	}

	resp := statusResponse{State: state, Free: free}
	if snap := s.snap.Load(); snap != nil {
		resp.Segments = snap.Count
		resp.Bytes = snap.Bytes
		resp.Held = snap.Held
	}
	writeJSON(w, http.StatusOK, resp)
}

func readJSON(r *http.Request, v any) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(body) == 0 || len(body) > maxBody {
		return false
	}
	return json.Unmarshal(body, v) == nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		b = []byte("{}")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeJSON(w, http.StatusMethodNotAllowed, struct{}{})
}

func notFound(w http.ResponseWriter) {
	writeJSON(w, http.StatusNotFound, struct{}{})
}

func badRequest(w http.ResponseWriter) {
	writeJSON(w, http.StatusBadRequest, struct{}{})
}

func writeStoreError(w http.ResponseWriter, err error) {
	if isNoSpace(err) {
		writeJSON(w, http.StatusInsufficientStorage, struct{}{})
		return
	}
	writeJSON(w, http.StatusInternalServerError, struct{}{})
}
