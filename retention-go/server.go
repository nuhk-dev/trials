package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"sync"
	"time"
)

type Server struct {
	cfg   Config
	store *Store

	mu   sync.Mutex
	snap *StatusData

	failed map[string]bool // paths whose removal failed; tried at most once per cycle set
	intern map[string]string
}

type StatusData struct {
	State    string
	Free     int64
	Segments int64
	Bytes    int64
	Held     int64
}

func NewServer(cfg Config) *Server {
	os.MkdirAll(cfg.StateDir, 0o700)
	s := &Server{
		cfg:    cfg,
		store:  NewStore(cfg.StateDir),
		failed: map[string]bool{},
		intern: map[string]string{},
	}
	s.store.Load()
	s.cycle() // fill the status snapshot before serving
	return s
}

func (s *Server) Routes() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("PUT /policy", s.handlePutPolicy)
	m.HandleFunc("PUT /hold", s.handlePutHold)
	m.HandleFunc("DELETE /hold/{id}", s.handleDeleteHold)
	m.HandleFunc("GET /holds", s.handleGetHolds)
	m.HandleFunc("GET /status", s.handleGetStatus)
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	})
	return m
}

func (s *Server) handlePutPolicy(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	p, err := decodePolicy(bytes.NewReader(body))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "malformed policy"})
		return
	}
	if err := s.store.SetPolicy(p); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

func (s *Server) handlePutHold(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	h, err := decodeHold(bytes.NewReader(body))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "malformed hold"})
		return
	}
	if err := s.store.PutHold(h); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

func (s *Server) handleDeleteHold(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteHold(r.PathValue("id")); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

func (s *Server) handleGetHolds(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"holds": s.store.HoldsList()})
}

func (s *Server) handleGetStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	d := *s.snap
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"state":    d.State,
		"free":     d.Free,
		"segments": d.Segments,
		"bytes":    d.Bytes,
		"held":     d.Held,
	})
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read error"})
		return nil, false
	}
	return body, true
}

func writeStoreErr(w http.ResponseWriter, err error) {
	code := http.StatusInternalServerError
	switch {
	case errors.Is(err, ErrCorrupted):
		code = http.StatusServiceUnavailable
	case errors.Is(err, ErrDiskFull):
		code = http.StatusInsufficientStorage
	case errors.Is(err, ErrConflict):
		code = http.StatusConflict
	case errors.Is(err, ErrNotFound):
		code = http.StatusNotFound
	}
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	w.Write(b)
}

// loop scans, plans and deletes every 200 ms: shortage is put right within
// half a second and age deletions land well inside 3 seconds.
func (s *Server) loop() {
	t := time.NewTicker(200 * time.Millisecond)
	for range t.C {
		s.cycle()
	}
}

func (s *Server) cycle() {
	clock, clockOK := readClock(s.cfg.ClockFile)
	pol, holdsByCam := s.store.Snapshot()
	segs := s.scan()
	free := statfsFree(s.cfg.VideoDir)
	var newestEnd, heldN, total int64
	for i := range segs {
		sg := &segs[i]
		end := sg.Start + sg.Length
		if end > newestEnd {
			newestEnd = end
		}
		total += sg.Size
		for _, iv := range holdsByCam[sg.Camera] {
			if sg.Start < iv[1] && iv[0] < end { // overlap
				sg.Held = true
				break
			}
		}
		if sg.Held {
			heldN++
		}
		if pol != nil {
			sg.Lim = limitsFor(pol, sg.Camera)
		}
	}
	var plan []seg
	if pol != nil {
		plan = planDeletions(segs, clockOK, effClock(clock, clockOK, newestEnd), free, pol.Reserve)
	}
	var removed, bytesRm int64
	for _, sg := range plan {
		if s.failed[sg.Path] {
			continue
		}
		if os.Remove(sg.Path) != nil {
			s.failed[sg.Path] = true // a file that cannot be deleted never stops the others
			continue
		}
		delete(s.failed, sg.Path)
		removed++
		bytesRm += sg.Size
	}
	state := "ok"
	if s.store.Corrupted() || pol == nil {
		state = "stopped"
	} else if free < pol.Reserve {
		state = "short"
	}
	s.mu.Lock()
	s.snap = &StatusData{
		State:    state,
		Free:     free + bytesRm,
		Segments: int64(len(segs)) - removed,
		Bytes:    total - bytesRm,
		Held:     heldN,
	}
	s.mu.Unlock()
}
