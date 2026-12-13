package main

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"
	"unicode/utf8"
)

const (
	maxIdentLen = 200    // id and key, in characters
	maxDataLen  = 32768  // data, in characters
	maxBody     = 4 << 20
)

type server struct {
	st *Store
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	dir := os.Getenv("DATA_DIR")
	if dir == "" {
		dir = "data"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Fatalf("data dir: %v", err)
	}
	st, err := NewStore(dir)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	s := &server{st: st}
	httpSrv := &http.Server{
		Addr:              "127.0.0.1:" + port,
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("listening on 127.0.0.1:%s (data %s)", port, dir)
	if err := httpSrv.ListenAndServe(); err != nil {
		log.Fatalf("serve: %v", err)
	}
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/put":
		if r.Method != http.MethodPost {
			jsonErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.put(w, r)
	case "/remove":
		if r.Method != http.MethodPost {
			jsonErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.remove(w, r)
	case "/since":
		if r.Method != http.MethodGet {
			jsonErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.since(w, r)
	default:
		jsonErr(w, http.StatusNotFound, "not found")
	}
}

func jsonErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func jsonOK(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(v)
}

// decode reads a JSON body, mapping an over-limit body to 413.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	defer r.Body.Close()
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		var mb *http.MaxBytesError
		if errors.As(err, &mb) {
			jsonErr(w, http.StatusRequestEntityTooLarge, "body too large")
		} else {
			jsonErr(w, http.StatusBadRequest, "malformed json")
		}
		return false
	}
	return true
}

func identOK(s string) bool { return len(s) > 0 && utf8.RuneCountInString(s) <= maxIdentLen }

type putReq struct {
	ID   *string `json:"id"`
	Data *string `json:"data"`
	Key  *string `json:"key"`
}

type removeReq struct {
	ID  *string `json:"id"`
	Key *string `json:"key"`
}

func (s *server) put(w http.ResponseWriter, r *http.Request) {
	var req putReq
	if !decode(w, r, &req) {
		return
	}
	if req.ID == nil || req.Data == nil || req.Key == nil {
		jsonErr(w, http.StatusBadRequest, "id, data and key are required")
		return
	}
	id, data, key := *req.ID, *req.Data, *req.Key
	if !identOK(id) || !identOK(key) {
		jsonErr(w, http.StatusBadRequest, "id and key must be non-empty and at most 200 characters")
		return
	}
	if utf8.RuneCountInString(data) > maxDataLen {
		jsonErr(w, http.StatusRequestEntityTooLarge, "data too long")
		return
	}
	n, err := s.st.Put(id, data, key)
	if err != nil {
		switch {
		case errors.Is(err, ErrConflict):
			jsonErr(w, http.StatusConflict, "key already used for a different request")
		case errors.Is(err, ErrFull):
			jsonErr(w, http.StatusInsufficientStorage, "disk full")
		default:
			jsonErr(w, http.StatusInternalServerError, "write failed")
		}
		return
	}
	jsonOK(w, map[string]uint64{"n": n})
}

func (s *server) remove(w http.ResponseWriter, r *http.Request) {
	var req removeReq
	if !decode(w, r, &req) {
		return
	}
	if req.ID == nil || req.Key == nil {
		jsonErr(w, http.StatusBadRequest, "id and key are required")
		return
	}
	id, key := *req.ID, *req.Key
	if !identOK(id) || !identOK(key) {
		jsonErr(w, http.StatusBadRequest, "id and key must be non-empty and at most 200 characters")
		return
	}
	n, err := s.st.Remove(id, key)
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			jsonErr(w, http.StatusNotFound, "id does not exist")
		case errors.Is(err, ErrConflict):
			jsonErr(w, http.StatusConflict, "key already used for a different request")
		case errors.Is(err, ErrFull):
			jsonErr(w, http.StatusInsufficientStorage, "disk full")
		default:
			jsonErr(w, http.StatusInternalServerError, "write failed")
		}
		return
	}
	jsonOK(w, map[string]uint64{"n": n})
}

type sinceParams struct {
	n    uint64
	limit int
	wait  int
}

func parseSince(w http.ResponseWriter, r *http.Request) (sinceParams, bool) {
	p := sinceParams{limit: 100, wait: 0}
	q := r.URL.Query()
	ns := q.Get("n")
	if ns == "" {
		jsonErr(w, http.StatusBadRequest, "n is required")
		return p, false
	}
	n, err := strconv.ParseInt(ns, 10, 64)
	if err != nil || n < 0 {
		jsonErr(w, http.StatusBadRequest, "n must be an integer >= 0")
		return p, false
	}
	p.n = uint64(n)
	if ls := q.Get("limit"); ls != "" {
		v, err := strconv.Atoi(ls)
		if err != nil || v < 1 || v > 1000 {
			jsonErr(w, http.StatusBadRequest, "limit must be 1..1000")
			return p, false
		}
		p.limit = v
	}
	if ws := q.Get("wait_ms"); ws != "" {
		v, err := strconv.Atoi(ws)
		if err != nil || v < 0 || v > 30000 {
			jsonErr(w, http.StatusBadRequest, "wait_ms must be 0..30000")
			return p, false
		}
		p.wait = v
	}
	return p, true
}

type sinceResp struct {
	Changes []changeOut `json:"changes"`
	Last    uint64      `json:"last"`
}

func (s *server) since(w http.ResponseWriter, r *http.Request) {
	p, ok := parseSince(w, r)
	if !ok {
		return
	}
	// An n above the feed is 410 at once, before any waiting.
	changes, last, err := s.st.Since(p.n, p.limit)
	if errors.Is(err, ErrFuture) {
		jsonErr(w, http.StatusGone, "n above feed")
		return
	}
	if len(changes) > 0 || p.wait == 0 {
		jsonOK(w, sinceResp{Changes: changes, Last: last})
		return
	}
	// Long poll: subscribe before scanning so no wake-up can be missed, then
	// loop: wake -> rescan, timeout -> final scan, client gone -> stop.
	sub := s.st.subscribe()
	t := time.NewTimer(time.Duration(p.wait) * time.Millisecond)
	defer t.Stop()
	for {
		changes, last, _ = s.st.Since(p.n, p.limit)
		if len(changes) > 0 {
			jsonOK(w, sinceResp{Changes: changes, Last: last})
			return
		}
		select {
		case <-sub:
			sub = s.st.subscribe()
		case <-t.C:
			changes, last, _ = s.st.Since(p.n, p.limit)
			jsonOK(w, sinceResp{Changes: changes, Last: last})
			return
		case <-r.Context().Done():
			return
		}
	}
}
