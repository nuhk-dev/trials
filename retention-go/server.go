package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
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

// Routes: known path + right method -> handler; known path + wrong method
// -> 405; anything else -> 404.
func (s *Server) Routes() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == "/policy":
			s.route(w, r, http.MethodPut, s.handlePutPolicy)
		case p == "/hold":
			s.route(w, r, http.MethodPut, s.handlePutHold)
		case p == "/holds":
			s.route(w, r, http.MethodGet, s.handleGetHolds)
		case p == "/status":
			s.route(w, r, http.MethodGet, s.handleGetStatus)
		case strings.HasPrefix(p, "/hold/"):
			id := p[len("/hold/"):]
			if id == "" || strings.Contains(id, "/") {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
				return
			}
			s.route(w, r, http.MethodDelete, func(w http.ResponseWriter, r *http.Request) {
				s.handleDeleteHold(w, r, id)
			})
		default:
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		}
	})
}

func (s *Server) route(w http.ResponseWriter, r *http.Request, allowed string, h http.HandlerFunc) {
	if r.Method != allowed {
		w.Header().Set("Allow", allowed)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	h(w, r)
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

func (s *Server) handleDeleteHold(w http.ResponseWriter, r *http.Request, id string) {
	if err := s.store.DeleteHold(id); err != nil {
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
	var newestEnd int64
	markHeld(segs, holdsByCam)
	for i := range segs {
		sg := &segs[i]
		if end := sg.Start + sg.Length; end > newestEnd {
			newestEnd = end
		}
		if pol != nil {
			sg.Lim = limitsFor(pol, sg.Camera)
		}
	}
	if pol != nil {
		plan := planDeletions(segs, clockOK, effClock(clock, clockOK, newestEnd), free, pol.Reserve, s.failed, maxPlanPerCycle)
		s.sweep(plan)
	}
	s.snapshot()
}

func markHeld(segs []seg, holdsByCam map[string][][2]int64) {
	for i := range segs {
		sg := &segs[i]
		end := sg.Start + sg.Length
		for _, iv := range holdsByCam[sg.Camera] {
			if sg.Start < iv[1] && iv[0] < end { // overlap
				sg.Held = true
				break
			}
		}
	}
}

// sweep deletes the plan. Before each removal the current holds are checked
// under the store lock, which PutHold also holds while it makes a new hold
// durable: once a PUT /hold is answered 200, every segment it covers that
// still exists is never removed. A file whose removal fails is remembered in
// failed and never stops the others.
func (s *Server) sweep(plan []seg) {
	for _, sg := range plan {
		if s.failed[sg.Path] {
			continue
		}
		s.store.mu.Lock()
		if s.store.overlapsLocked(sg.Camera, sg.Start, sg.Start+sg.Length) {
			s.store.mu.Unlock()
			continue
		}
		err := removeFile(sg.Path)
		s.store.mu.Unlock()
		if err != nil {
			s.failed[sg.Path] = true
			continue
		}
		delete(s.failed, sg.Path)
	}
}

// snapshot fills the status snapshot from a fresh scan and statfs.
func (s *Server) snapshot() {
	pol, holdsByCam := s.store.Snapshot()
	segs := s.scan()
	free := statfsFree(s.cfg.VideoDir)
	markHeld(segs, holdsByCam)
	var heldN, total int64
	for i := range segs {
		total += segs[i].Size
		if segs[i].Held {
			heldN++
		}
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
		Free:     free,
		Segments: int64(len(segs)),
		Bytes:    total,
		Held:     heldN,
	}
	s.mu.Unlock()
}
