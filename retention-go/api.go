package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const maxBody = 1 << 20

func writeJSON(w http.ResponseWriter, code int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		code = http.StatusInternalServerError
		data = []byte(`{"error":"encode"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(code)
	w.Write(data)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/policy":
		if r.Method != http.MethodPut {
			methodNotAllowed(w, "PUT")
			return
		}
		s.putPolicy(w, r)
	case p == "/hold":
		if r.Method != http.MethodPut {
			methodNotAllowed(w, "PUT")
			return
		}
		s.putHold(w, r)
	case strings.HasPrefix(p, "/hold/"):
		id := p[len("/hold/"):]
		if id == "" || strings.Contains(id, "/") {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
		if r.Method != http.MethodDelete {
			methodNotAllowed(w, "DELETE")
			return
		}
		s.deleteHold(w, id)
	case p == "/holds":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		s.getHolds(w)
	case p == "/status":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		s.getStatus(w)
	default:
		writeErr(w, http.StatusNotFound, "not found")
	}
}

// readObject parses the body as exactly one JSON object, numbers kept exact.
func readObject(r *http.Request) (map[string]any, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	m, ok := v.(map[string]any)
	return m, ok
}

// asInt accepts a JSON number that is a whole number in [0, MaxInt64].
func asInt(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	str := string(n)
	if i, err := strconv.ParseInt(str, 10, 64); err == nil {
		return i, i >= 0
	}
	f, _, err := big.ParseFloat(str, 10, 512, big.ToNearestEven)
	if err != nil || f.Sign() < 0 || !f.IsInt() {
		return 0, false
	}
	i, acc := f.Int64()
	if acc != big.Exact {
		return 0, false
	}
	return i, true
}

func (s *Server) putPolicy(w http.ResponseWriter, r *http.Request) {
	m, ok := readObject(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "malformed")
		return
	}
	reserve, ok := asInt(m["reserve"])
	if !ok {
		writeErr(w, http.StatusBadRequest, "reserve")
		return
	}
	raw, ok := m["cameras"].(map[string]any)
	if !ok {
		writeErr(w, http.StatusBadRequest, "cameras")
		return
	}
	cams := make(map[string]Limits, len(raw))
	for k, v := range raw {
		if k != "*" && !validName(k) {
			writeErr(w, http.StatusBadRequest, "camera name")
			return
		}
		o, ok := v.(map[string]any)
		if !ok {
			writeErr(w, http.StatusBadRequest, "camera limits")
			return
		}
		mn, ok1 := asInt(o["min"])
		mx, ok2 := asInt(o["max"])
		if !ok1 || !ok2 || mn > mx {
			writeErr(w, http.StatusBadRequest, "min/max")
			return
		}
		cams[k] = Limits{Min: mn, Max: mx}
	}
	if _, ok := cams["*"]; !ok {
		writeErr(w, http.StatusBadRequest, `"*" required`)
		return
	}
	pol := &Policy{Reserve: reserve, Cameras: cams}

	s.changeMu.Lock()
	defer s.changeMu.Unlock()
	if s.damaged {
		writeErr(w, http.StatusServiceUnavailable, "records damaged")
		return
	}
	s.mu.RLock()
	holds := s.holds
	s.mu.RUnlock()
	data, err := encodeState(pol, holds)
	if err == nil {
		err = writeState(s.stateDir, data)
	}
	if err != nil {
		log.Printf("store policy: %v", err)
		writeErr(w, http.StatusInsufficientStorage, "cannot store")
		return
	}
	s.mu.Lock()
	s.policy = pol
	s.gen++
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, struct{}{})
}

func (s *Server) putHold(w http.ResponseWriter, r *http.Request) {
	m, ok := readObject(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "malformed")
		return
	}
	id, ok1 := m["id"].(string)
	cam, ok2 := m["camera"].(string)
	from, ok3 := asInt(m["from"])
	to, ok4 := asInt(m["to"])
	if !ok1 || !ok2 || !ok3 || !ok4 || !validName(id) || !validName(cam) || from >= to {
		writeErr(w, http.StatusBadRequest, "malformed hold")
		return
	}
	h := Hold{ID: id, Camera: cam, From: from, To: to}

	s.changeMu.Lock()
	defer s.changeMu.Unlock()
	if s.damaged {
		writeErr(w, http.StatusServiceUnavailable, "records damaged")
		return
	}
	s.mu.RLock()
	pol, holds := s.policy, s.holds
	s.mu.RUnlock()
	if old, exists := holds[id]; exists {
		if old == h {
			writeJSON(w, http.StatusOK, struct{}{})
		} else {
			writeErr(w, http.StatusConflict, "hold id in use")
		}
		return
	}
	next := make(map[string]Hold, len(holds)+1)
	for k, v := range holds {
		next[k] = v
	}
	next[id] = h
	data, err := encodeState(pol, next)
	if err == nil {
		err = writeState(s.stateDir, data)
	}
	if err != nil {
		log.Printf("store hold: %v", err)
		writeErr(w, http.StatusInsufficientStorage, "cannot store")
		return
	}
	s.setHolds(next)
	writeJSON(w, http.StatusOK, struct{}{})
}

func (s *Server) deleteHold(w http.ResponseWriter, id string) {
	s.changeMu.Lock()
	defer s.changeMu.Unlock()
	if s.damaged {
		writeErr(w, http.StatusServiceUnavailable, "records damaged")
		return
	}
	s.mu.RLock()
	pol, holds := s.policy, s.holds
	s.mu.RUnlock()
	if _, exists := holds[id]; !exists {
		writeErr(w, http.StatusNotFound, "no such hold")
		return
	}
	next := make(map[string]Hold, len(holds))
	for k, v := range holds {
		if k != id {
			next[k] = v
		}
	}
	data, err := encodeState(pol, next)
	if err == nil {
		err = writeState(s.stateDir, data)
	}
	if err != nil {
		log.Printf("store hold removal: %v", err)
		writeErr(w, http.StatusInsufficientStorage, "cannot store")
		return
	}
	s.setHolds(next)
	writeJSON(w, http.StatusOK, struct{}{})
}

func (s *Server) getHolds(w http.ResponseWriter) {
	s.mu.RLock()
	list := sortedHolds(s.holds)
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"holds": list})
}

func (s *Server) getStatus(w http.ResponseWriter) {
	// Right after a (re)start, wait briefly for the first scan so the counts
	// are real rather than empty.
	if s.scanned != nil {
		select {
		case <-s.scanned:
		case <-time.After(5 * time.Second):
		}
	}
	free, err := freeBytes(s.videoDir)
	if err != nil {
		free = 0
	}
	snap := s.snap.Load()
	var segments, total, held int64
	s.mu.RLock()
	pol, damaged, byCam := s.policy, s.damaged, s.holdsByCam
	if snap != nil {
		segments = int64(len(snap.segs))
		total = snap.bytes
		if len(byCam) > 0 {
			camHolds := make([][]Hold, len(snap.cams))
			for i, c := range snap.cams {
				camHolds[i] = byCam[c]
			}
			for i := range snap.segs {
				g := &snap.segs[i]
				end := g.end()
				for _, h := range camHolds[g.cam] {
					if g.start < h.To && h.From < end {
						held++
						break
					}
				}
			}
		}
	}
	s.mu.RUnlock()
	state := "ok"
	if damaged || pol == nil {
		state = "stopped"
	} else if free < pol.Reserve {
		state = "short"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"state":    state,
		"free":     free,
		"segments": segments,
		"bytes":    total,
		"held":     held,
	})
}
