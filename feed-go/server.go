package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"unicode/utf8"
)

// maxBody bounds how much of a request body we will read. A valid /put body is
// at most ~133 KiB; anything larger means data exceeds the 32768-char limit.
const maxBody = 1 << 20

type httpServer struct {
	s *store
}

func newServer(st *store) *httpServer { return &httpServer{s: st} }

func (h *httpServer) handler(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/put":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, errObj("method not allowed"))
			return
		}
		h.put(w, r)
	case "/remove":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, errObj("method not allowed"))
			return
		}
		h.remove(w, r)
	case "/since":
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, errObj("method not allowed"))
			return
		}
		h.since(w, r)
	default:
		writeJSON(w, http.StatusNotFound, errObj("not found"))
	}
}

func (h *httpServer) put(w http.ResponseWriter, r *http.Request) {
	body, status, ok := readBody(r, maxBody)
	if !ok {
		writeJSON(w, status, errObj("payload too large"))
		return
	}
	var req struct {
		ID   *string `json:"id"`
		Data *string `json:"data"`
		Key  *string `json:"key"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errObj("malformed request"))
		return
	}
	if req.ID == nil || req.Data == nil || req.Key == nil {
		writeJSON(w, http.StatusBadRequest, errObj("missing field"))
		return
	}
	id, key, data := *req.ID, *req.Key, *req.Data
	if !validLenRunes(id, maxIDRunes) || !validLenRunes(key, maxKeyRunes) {
		writeJSON(w, http.StatusBadRequest, errObj("bad id or key"))
		return
	}
	if utf8.RuneCountInString(data) > maxDataRunes {
		writeJSON(w, http.StatusRequestEntityTooLarge, errObj("data too large"))
		return
	}
	n, status := h.s.commitPath(key, id, true, data)
	writeJSON(w, status, map[string]any{"n": n})
}

func (h *httpServer) remove(w http.ResponseWriter, r *http.Request) {
	body, status, ok := readBody(r, maxBody)
	if !ok {
		writeJSON(w, http.StatusBadRequest, errObj("malformed request"))
		return
	}
	var req struct {
		ID  *string `json:"id"`
		Key *string `json:"key"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errObj("malformed request"))
		return
	}
	if req.ID == nil || req.Key == nil {
		writeJSON(w, http.StatusBadRequest, errObj("missing field"))
		return
	}
	if !validLenRunes(*req.ID, maxIDRunes) || !validLenRunes(*req.Key, maxKeyRunes) {
		writeJSON(w, http.StatusBadRequest, errObj("bad id or key"))
		return
	}
	n, status := h.s.commitPath(*req.Key, *req.ID, false, "")
	writeJSON(w, status, map[string]any{"n": n})
}

func (h *httpServer) since(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	n, sp, ok := parseSince(q)
	if !ok {
		writeJSON(w, http.StatusBadRequest, errObj("bad query"))
		return
	}
	changes, last, st := h.s.since(n, sp.limit, sp.waitMs)
	writeJSON(w, st, map[string]any{"changes": changes, "last": last})
}

type sinceParams struct {
	n     int64
	limit int
	waitMs int64
}

func parseSince(q map[string][]string) (int64, *sinceParams, bool) {
	v := func(k string) string {
		if vals, ok := q[k]; ok && len(vals) > 0 {
			return vals[0]
		}
		return ""
	}
	nStr := v("n")
	if nStr == "" {
		return 0, nil, false
	}
	n, err := strconv.ParseInt(nStr, 10, 64)
	if err != nil || n < 0 {
		return 0, nil, false
	}
	limit := 100
	if s := v("limit"); s != "" {
		l, err := strconv.Atoi(s)
		if err != nil || l < 1 || l > 1000 {
			return 0, nil, false
		}
		limit = l
	}
	waitMs := int64(0)
	if s := v("wait_ms"); s != "" {
		w, err := strconv.ParseInt(s, 10, 64)
		if err != nil || w < 0 || w > 30000 {
			return 0, nil, false
		}
		waitMs = w
	}
	return n, &sinceParams{n: n, limit: limit, waitMs: waitMs}, true
}

// ---- small helpers ----

func validLenRunes(s string, max int) bool {
	return utf8.RuneCountInString(s) > 0 && utf8.RuneCountInString(s) <= max
}

// readBody reads the request body, capped at limit bytes. For /put an overflow
// is 413; for /remove it is treated as malformed (400).
func readBody(r *http.Request, limit int) (body []byte, status int, ok bool) {
	b, err := io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
	if err != nil {
		return nil, http.StatusBadRequest, false
	}
	if int64(len(b)) > int64(limit) {
		return nil, http.StatusRequestEntityTooLarge, false
	}
	return b, 200, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func errObj(msg string) map[string]any { return map[string]any{"error": msg} }
