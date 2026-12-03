package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
)

const maxBody = 1 << 20

var errBad = errors.New("malformed")

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		code = http.StatusInternalServerError
		b = []byte(`{"error":"internal"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func writeOK(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, struct{}{})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/policy":
		if r.Method != http.MethodPut {
			fail(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.putPolicy(w, r)
	case p == "/hold":
		if r.Method != http.MethodPut {
			fail(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.putHold(w, r)
	case strings.HasPrefix(p, "/hold/"):
		id := p[len("/hold/"):]
		if id == "" || strings.Contains(id, "/") {
			fail(w, http.StatusNotFound, "not found")
			return
		}
		if r.Method != http.MethodDelete {
			fail(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.deleteHold(w, id)
	case p == "/holds":
		if r.Method != http.MethodGet {
			fail(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.getHolds(w)
	case p == "/status":
		if r.Method != http.MethodGet {
			fail(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.getStatus(w)
	default:
		fail(w, http.StatusNotFound, "not found")
	}
}

func readBody(r *http.Request) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxBody {
		return nil, errBad
	}
	return b, nil
}

// parseObject parses raw JSON that must be an object.
func parseObject(raw []byte) (map[string]json.RawMessage, error) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || t[0] != '{' {
		return nil, errBad
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(t, &m); err != nil || m == nil {
		return nil, errBad
	}
	return m, nil
}

// parseNonNegInt accepts only a plain JSON integer literal, 0 or more.
func parseNonNegInt(raw json.RawMessage) (int64, error) {
	t := strings.TrimSpace(string(raw))
	if !allDigits(t) {
		return 0, errBad
	}
	if len(t) > 1 && t[0] == '0' {
		return 0, errBad
	}
	v, err := strconv.ParseInt(t, 10, 64)
	if err != nil {
		return 0, errBad
	}
	return v, nil
}

func parseString(raw json.RawMessage) (string, error) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || t[0] != '"' {
		return "", errBad
	}
	var v string
	if err := json.Unmarshal(t, &v); err != nil {
		return "", errBad
	}
	return v, nil
}

func field(m map[string]json.RawMessage, k string) (json.RawMessage, error) {
	v, ok := m[k]
	if !ok {
		return nil, errBad
	}
	return v, nil
}

func intField(m map[string]json.RawMessage, k string) (int64, error) {
	v, err := field(m, k)
	if err != nil {
		return 0, err
	}
	return parseNonNegInt(v)
}

func parsePolicy(body []byte) (*Policy, error) {
	m, err := parseObject(body)
	if err != nil {
		return nil, err
	}
	reserve, err := intField(m, "reserve")
	if err != nil {
		return nil, err
	}
	rawCams, err := field(m, "cameras")
	if err != nil {
		return nil, err
	}
	cams, err := parseObject(rawCams)
	if err != nil {
		return nil, err
	}
	p := &Policy{Reserve: reserve, Cameras: make(map[string]CamPolicy, len(cams))}
	for name, raw := range cams {
		if name != "*" && !validID(name) {
			return nil, errBad
		}
		cm, err := parseObject(raw)
		if err != nil {
			return nil, err
		}
		mn, err := intField(cm, "min")
		if err != nil {
			return nil, err
		}
		mx, err := intField(cm, "max")
		if err != nil {
			return nil, err
		}
		if mn > mx {
			return nil, errBad
		}
		p.Cameras[name] = CamPolicy{Min: mn, Max: mx}
	}
	if _, ok := p.Cameras["*"]; !ok {
		return nil, errBad
	}
	return p, nil
}

func parseHold(body []byte) (Hold, error) {
	var h Hold
	m, err := parseObject(body)
	if err != nil {
		return h, err
	}
	raw, err := field(m, "id")
	if err != nil {
		return h, err
	}
	if h.ID, err = parseString(raw); err != nil {
		return h, err
	}
	raw, err = field(m, "camera")
	if err != nil {
		return h, err
	}
	if h.Camera, err = parseString(raw); err != nil {
		return h, err
	}
	if h.From, err = intField(m, "from"); err != nil {
		return h, err
	}
	if h.To, err = intField(m, "to"); err != nil {
		return h, err
	}
	if !validHold(h) {
		return h, errBad
	}
	return h, nil
}

func (s *Server) putPolicy(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "malformed")
		return
	}
	pol, err := parsePolicy(body)
	if err != nil {
		fail(w, http.StatusBadRequest, "malformed")
		return
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if s.checkSaved() {
		fail(w, http.StatusServiceUnavailable, "records damaged")
		return
	}
	// s.holds and s.policy are only written with saveMu held, so reading
	// them here under saveMu is safe.
	if err := s.commit(pol, s.holds, false); err != nil {
		fail(w, http.StatusInsufficientStorage, "cannot store")
		return
	}
	writeOK(w)
}

func (s *Server) putHold(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "malformed")
		return
	}
	h, err := parseHold(body)
	if err != nil {
		fail(w, http.StatusBadRequest, "malformed")
		return
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if s.checkSaved() {
		fail(w, http.StatusServiceUnavailable, "records damaged")
		return
	}
	if old, exists := s.holds[h.ID]; exists {
		if old == h {
			writeOK(w)
		} else {
			fail(w, http.StatusConflict, "hold exists with different values")
		}
		return
	}
	nh := make(map[string]Hold, len(s.holds)+1)
	for k, v := range s.holds {
		nh[k] = v
	}
	nh[h.ID] = h
	if err := s.commit(s.policy, nh, true); err != nil {
		fail(w, http.StatusInsufficientStorage, "cannot store")
		return
	}
	writeOK(w)
}

func (s *Server) deleteHold(w http.ResponseWriter, id string) {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if s.checkSaved() {
		fail(w, http.StatusServiceUnavailable, "records damaged")
		return
	}
	if _, exists := s.holds[id]; !exists {
		fail(w, http.StatusNotFound, "no such hold")
		return
	}
	nh := make(map[string]Hold, len(s.holds))
	for k, v := range s.holds {
		if k != id {
			nh[k] = v
		}
	}
	if err := s.commit(s.policy, nh, false); err != nil {
		fail(w, http.StatusInsufficientStorage, "cannot store")
		return
	}
	writeOK(w)
}

func (s *Server) getHolds(w http.ResponseWriter) {
	s.mu.Lock()
	list := sortedHolds(s.holds)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string][]Hold{"holds": list})
}

type statusResp struct {
	State    string `json:"state"`
	Free     int64  `json:"free"`
	Segments int64  `json:"segments"`
	Bytes    int64  `json:"bytes"`
	Held     int64  `json:"held"`
}

func (s *Server) getStatus(w http.ResponseWriter) {
	free, err := freeBytes(s.videoDir)
	if err != nil {
		free = 0
	}
	pol, stopped := s.snapshot()
	state := "ok"
	if stopped {
		state = "stopped"
	} else if free < pol.Reserve {
		state = "short"
	}
	s.statMu.Lock()
	resp := statusResp{State: state, Free: free, Segments: s.segCount, Bytes: s.segBytes, Held: s.heldCount}
	s.statMu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}
