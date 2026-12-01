package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"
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

func (s *Service) handlePolicy(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(r)
	if !ok {
		badRequest(w)
		return
	}
	pol, ok := parsePolicyRequest(body)
	if !ok {
		badRequest(w)
		return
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
	body, ok := readBody(r)
	if !ok {
		badRequest(w)
		return
	}
	h, ok := parseHoldRequest(body)
	if !ok {
		badRequest(w)
		return
	}

	s.mu.Lock()
	if s.damaged {
		s.mu.Unlock()
		writeJSON(w, http.StatusServiceUnavailable, struct{}{})
		return
	}
	if old, exists := s.holds[h.ID]; exists {
		s.mu.Unlock()
		if old == *h {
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
	next[h.ID] = *h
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

// readBody reads a bounded request body and insists on a single, valid,
// well-formed UTF-8 JSON value. Duplicate object keys are rejected by
// strictJSON, so the typed decode below cannot silently pick a winner.
func readBody(r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(body) == 0 || len(body) > maxBody {
		return nil, false
	}
	if !utf8.Valid(body) || !strictJSON(body) {
		return nil, false
	}
	return body, true
}

// strictJSON walks the whole document once, rejecting duplicate object keys,
// stray tokens and trailing data. Types and value ranges are checked later.
func strictJSON(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkJSON(dec); err != nil {
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		return false
	}
	return true
}

func walkJSON(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, isDelim := tok.(json.Delim)
	if !isDelim {
		switch tok.(type) {
		case string, json.Number, float64, bool, nil:
			return nil
		default:
			return errors.New("unexpected token")
		}
	}
	switch d {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kt.(string)
			if !ok {
				return errors.New("object key is not a string")
			}
			if _, dup := seen[key]; dup {
				return errors.New("duplicate object key")
			}
			seen[key] = struct{}{}
			if err := walkJSON(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("unterminated object")
		}
		return nil
	case '[':
		for dec.More() {
			if err := walkJSON(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("unterminated array")
		}
		return nil
	default:
		return errors.New("unexpected delimiter")
	}
}

func decodeObject(raw []byte) (map[string]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

// onlyKeys enforces the exact, case-sensitive schema: no unknown fields and
// no case-insensitive aliases.
func onlyKeys(m map[string]json.RawMessage, allowed ...string) bool {
	for k := range m {
		found := false
		for _, a := range allowed {
			if k == a {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func decodeString(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	var v *string
	if err := json.Unmarshal(raw, &v); err != nil || v == nil {
		return "", false
	}
	return *v, true
}

func decodeInt(raw json.RawMessage) (int64, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	var v *int64
	if err := json.Unmarshal(raw, &v); err != nil || v == nil {
		return 0, false
	}
	return *v, true
}

func parsePolicyRequest(body []byte) (*Policy, bool) {
	top, ok := decodeObject(body)
	if !ok || !onlyKeys(top, "reserve", "cameras") {
		return nil, false
	}
	rawReserve, ok := top["reserve"]
	if !ok {
		return nil, false
	}
	reserve, ok := decodeInt(rawReserve)
	if !ok || reserve < 0 {
		return nil, false
	}
	rawCams, ok := top["cameras"]
	if !ok {
		return nil, false
	}
	cams, ok := decodeObject(rawCams)
	if !ok {
		return nil, false
	}
	if _, ok := cams["*"]; !ok {
		return nil, false
	}
	pol := &Policy{Reserve: reserve, Cameras: make(map[string]CameraRule, len(cams))}
	for name, raw := range cams {
		if name != "*" && !cameraRe.MatchString(name) {
			return nil, false
		}
		rule, ok := decodeObject(raw)
		if !ok || !onlyKeys(rule, "min", "max") {
			return nil, false
		}
		rawMin, ok := rule["min"]
		if !ok {
			return nil, false
		}
		rawMax, ok := rule["max"]
		if !ok {
			return nil, false
		}
		min, ok := decodeInt(rawMin)
		if !ok || min < 0 {
			return nil, false
		}
		max, ok := decodeInt(rawMax)
		if !ok || max < min {
			return nil, false
		}
		pol.Cameras[name] = CameraRule{Min: min, Max: max}
	}
	return pol, true
}

func parseHoldRequest(body []byte) (*Hold, bool) {
	top, ok := decodeObject(body)
	if !ok || !onlyKeys(top, "id", "camera", "from", "to") {
		return nil, false
	}
	rawID, ok := top["id"]
	if !ok {
		return nil, false
	}
	id, ok := decodeString(rawID)
	if !ok || !idRe.MatchString(id) {
		return nil, false
	}
	rawCamera, ok := top["camera"]
	if !ok {
		return nil, false
	}
	camera, ok := decodeString(rawCamera)
	if !ok || !cameraRe.MatchString(camera) {
		return nil, false
	}
	rawFrom, ok := top["from"]
	if !ok {
		return nil, false
	}
	from, ok := decodeInt(rawFrom)
	if !ok || from < 0 {
		return nil, false
	}
	rawTo, ok := top["to"]
	if !ok {
		return nil, false
	}
	to, ok := decodeInt(rawTo)
	if !ok || to < 0 || from >= to {
		return nil, false
	}
	return &Hold{ID: id, Camera: camera, From: from, To: to}, true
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
