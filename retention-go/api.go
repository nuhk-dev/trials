package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
)

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		code = http.StatusInternalServerError
		b = []byte(`{"error":"internal"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	w.Write(b)
	w.Write([]byte("\n"))
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/policy":
		if r.Method != http.MethodPut {
			writeErr(w, 405, "method not allowed")
			return
		}
		s.handlePolicy(w, r)
	case p == "/hold":
		if r.Method != http.MethodPut {
			writeErr(w, 405, "method not allowed")
			return
		}
		s.handlePutHold(w, r)
	case strings.HasPrefix(p, "/hold/"):
		id := p[len("/hold/"):]
		if id == "" || strings.Contains(id, "/") {
			writeErr(w, 404, "not found")
			return
		}
		if r.Method != http.MethodDelete {
			writeErr(w, 405, "method not allowed")
			return
		}
		s.handleDeleteHold(w, id)
	case p == "/holds":
		if r.Method != http.MethodGet {
			writeErr(w, 405, "method not allowed")
			return
		}
		s.handleHolds(w)
	case p == "/status":
		if r.Method != http.MethodGet {
			writeErr(w, 405, "method not allowed")
			return
		}
		s.handleStatus(w)
	default:
		writeErr(w, 404, "not found")
	}
}

func readObject(r *http.Request) (map[string]any, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}
	m, ok := v.(map[string]any)
	return m, ok
}

func asInt(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := strconv.ParseInt(string(n), 10, 64)
	if err != nil {
		return 0, false
	}
	return i, true
}

func parsePolicy(m map[string]any) (*Policy, bool) {
	reserve, ok := asInt(m["reserve"])
	if !ok || reserve < 0 {
		return nil, false
	}
	cv, ok := m["cameras"].(map[string]any)
	if !ok {
		return nil, false
	}
	cams := make(map[string]Limits, len(cv))
	for k, v := range cv {
		if k != "*" && !validName(k) {
			return nil, false
		}
		lm, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		mn, ok1 := asInt(lm["min"])
		mx, ok2 := asInt(lm["max"])
		if !ok1 || !ok2 || mn < 0 || mx < mn {
			return nil, false
		}
		cams[k] = Limits{Min: mn, Max: mx}
	}
	if _, ok := cams["*"]; !ok {
		return nil, false
	}
	return &Policy{Reserve: reserve, Cameras: cams}, true
}

func parseHold(m map[string]any) (Hold, bool) {
	id, ok1 := m["id"].(string)
	cam, ok2 := m["camera"].(string)
	from, ok3 := asInt(m["from"])
	to, ok4 := asInt(m["to"])
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return Hold{}, false
	}
	h := Hold{ID: id, Camera: cam, From: from, To: to}
	return h, validHold(h)
}

func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	m, ok := readObject(r)
	if !ok {
		writeErr(w, 400, "malformed")
		return
	}
	pol, ok := parsePolicy(m)
	if !ok {
		writeErr(w, 400, "malformed")
		return
	}
	code := func() int {
		s.saveMu.Lock()
		defer s.saveMu.Unlock()
		s.verifyRecordsSaveLocked()
		s.mu.Lock()
		damaged := s.damaged
		holds := s.holds // only replaced under saveMu, which we hold
		s.mu.Unlock()
		if damaged {
			return 503
		}
		if err := s.persistSaveLocked(pol, holds); err != nil {
			logf("storing policy failed: %v", err)
			return 507
		}
		s.mu.Lock()
		s.policy = pol
		s.mu.Unlock()
		return 200
	}()
	s.answerChange(w, code)
}

func (s *Server) handlePutHold(w http.ResponseWriter, r *http.Request) {
	m, ok := readObject(r)
	if !ok {
		writeErr(w, 400, "malformed")
		return
	}
	h, ok := parseHold(m)
	if !ok {
		writeErr(w, 400, "malformed")
		return
	}
	code := func() int {
		s.saveMu.Lock()
		defer s.saveMu.Unlock()
		s.verifyRecordsSaveLocked()
		s.mu.Lock()
		if s.damaged {
			s.mu.Unlock()
			return 503
		}
		if old, exists := s.holds[h.ID]; exists {
			s.mu.Unlock()
			if old == h {
				return 200
			}
			return 409
		}
		nh := make(map[string]Hold, len(s.holds)+1)
		for k, v := range s.holds {
			nh[k] = v
		}
		nh[h.ID] = h
		// Protect the hold's segments from deletion before it is stored, so
		// that by the time 200 is answered no deletion can touch them.
		s.byCam = buildByCam(nh)
		pol := s.policy
		s.mu.Unlock()
		if err := s.persistSaveLocked(pol, nh); err != nil {
			logf("storing hold failed: %v", err)
			s.mu.Lock()
			s.byCam = buildByCam(s.holds)
			s.mu.Unlock()
			return 507
		}
		s.mu.Lock()
		s.holds = nh
		s.mu.Unlock()
		return 200
	}()
	s.answerChange(w, code)
}

func (s *Server) handleDeleteHold(w http.ResponseWriter, id string) {
	code := func() int {
		s.saveMu.Lock()
		defer s.saveMu.Unlock()
		s.verifyRecordsSaveLocked()
		s.mu.Lock()
		if s.damaged {
			s.mu.Unlock()
			return 503
		}
		if _, exists := s.holds[id]; !exists {
			s.mu.Unlock()
			return 404
		}
		nh := make(map[string]Hold, len(s.holds))
		for k, v := range s.holds {
			if k != id {
				nh[k] = v
			}
		}
		pol := s.policy
		s.mu.Unlock()
		// The hold keeps protecting its segments until the removal is stored.
		if err := s.persistSaveLocked(pol, nh); err != nil {
			logf("removing hold failed: %v", err)
			return 507
		}
		s.mu.Lock()
		s.holds = nh
		s.byCam = buildByCam(nh)
		s.mu.Unlock()
		return 200
	}()
	s.answerChange(w, code)
}

func (s *Server) answerChange(w http.ResponseWriter, code int) {
	switch code {
	case 200:
		writeJSON(w, 200, struct{}{})
	case 404:
		writeErr(w, 404, "not found")
	case 409:
		writeErr(w, 409, "conflict")
	case 503:
		writeErr(w, 503, "records damaged")
	case 507:
		writeErr(w, 507, "insufficient storage")
	default:
		writeErr(w, code, "error")
	}
}

func (s *Server) handleHolds(w http.ResponseWriter) {
	s.checkIntegrity()
	s.mu.Lock()
	damaged := s.damaged
	list := sortedHolds(s.holds)
	s.mu.Unlock()
	if damaged {
		writeErr(w, 503, "records damaged")
		return
	}
	writeJSON(w, 200, map[string]any{"holds": list})
}

func (s *Server) handleStatus(w http.ResponseWriter) {
	s.checkIntegrity()
	s.mu.Lock()
	pol := s.policy
	damaged := s.damaged
	s.mu.Unlock()
	free, err := freeBytes(s.videoDir)
	if err != nil {
		free = 0
	}
	state := "ok"
	if damaged || pol == nil {
		state = "stopped"
	} else if free < pol.Reserve {
		state = "short"
	}
	s.statMu.Lock()
	st := s.stats
	s.statMu.Unlock()
	writeJSON(w, 200, map[string]any{
		"state":    state,
		"free":     free,
		"segments": st.segments,
		"bytes":    st.bytes,
		"held":     st.held,
	})
}
