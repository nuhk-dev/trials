package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"
)

type handler struct {
	s *Store
}

func newHandler(s *Store) *handler {
	return &handler{s: s}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/put":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		h.put(w, r)
	case "/remove":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		h.remove(w, r)
	case "/since":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		h.since(w, r)
	default:
		writeError(w, http.StatusNotFound, "unknown path")
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	b, _ := json.Marshal(struct {
		Error string `json:"error"`
	}{msg})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}

func writeN(w http.ResponseWriter, n uint64) {
	b, _ := json.Marshal(struct {
		N uint64 `json:"n"`
	}{n})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

func writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errNotFound):
		writeError(w, http.StatusNotFound, "not found")
	case errors.Is(err, errConflict):
		writeError(w, http.StatusConflict, "key conflict")
	case errors.Is(err, errDiskFull):
		writeError(w, http.StatusInsufficientStorage, "disk full")
	default:
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

// decodeBody reads exactly one JSON value into dst.
func decodeBody(w http.ResponseWriter, r *http.Request, dst any) (int, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return http.StatusRequestEntityTooLarge, false
		}
		return http.StatusBadRequest, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return http.StatusBadRequest, false
	}
	return 0, true
}

func validString(s string, maxChars int) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	return utf8.RuneCountInString(s) <= maxChars
}

// jsonString accepts a JSON string and rejects null, numbers, objects, etc.
func jsonString(raw json.RawMessage, required bool) (string, bool) {
	if len(raw) == 0 {
		return "", !required
	}
	var p *string
	if err := json.Unmarshal(raw, &p); err != nil || p == nil {
		return "", false
	}
	return *p, true
}

func (h *handler) put(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID   json.RawMessage `json:"id"`
		Data json.RawMessage `json:"data"`
		Key  json.RawMessage `json:"key"`
	}
	if status, ok := decodeBody(w, r, &body); !ok {
		writeError(w, status, "malformed request")
		return
	}
	id, ok := jsonString(body.ID, true)
	if !ok {
		writeError(w, http.StatusBadRequest, "bad id")
		return
	}
	key, ok := jsonString(body.Key, true)
	if !ok {
		writeError(w, http.StatusBadRequest, "bad key")
		return
	}
	data, ok := jsonString(body.Data, false)
	if !ok {
		writeError(w, http.StatusBadRequest, "bad data")
		return
	}
	if !validString(id, maxIDChars) || !validString(key, maxKeyChars) {
		writeError(w, http.StatusBadRequest, "bad id or key")
		return
	}
	if utf8.RuneCountInString(data) > maxDataChars {
		writeError(w, http.StatusRequestEntityTooLarge, "data too long")
		return
	}
	n, err := h.s.Put(id, []byte(data), key)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeN(w, n)
}

func (h *handler) remove(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID  json.RawMessage `json:"id"`
		Key json.RawMessage `json:"key"`
	}
	if status, ok := decodeBody(w, r, &body); !ok {
		writeError(w, status, "malformed request")
		return
	}
	id, ok := jsonString(body.ID, true)
	if !ok {
		writeError(w, http.StatusBadRequest, "bad id")
		return
	}
	key, ok := jsonString(body.Key, true)
	if !ok {
		writeError(w, http.StatusBadRequest, "bad key")
		return
	}
	if !validString(id, maxIDChars) || !validString(key, maxKeyChars) {
		writeError(w, http.StatusBadRequest, "bad id or key")
		return
	}
	n, err := h.s.Remove(id, key)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeN(w, n)
}

func (h *handler) since(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	nStr := q.Get("n")
	if nStr == "" {
		writeError(w, http.StatusBadRequest, "n is required")
		return
	}
	n, err := strconv.ParseUint(nStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad n")
		return
	}

	limit := 100
	if vals, ok := q["limit"]; ok {
		if len(vals) != 1 || vals[0] == "" {
			writeError(w, http.StatusBadRequest, "bad limit")
			return
		}
		v, err := strconv.Atoi(vals[0])
		if err != nil || v < 1 || v > 1000 {
			writeError(w, http.StatusBadRequest, "bad limit")
			return
		}
		limit = v
	}

	waitMS := 0
	if vals, ok := q["wait_ms"]; ok {
		if len(vals) != 1 || vals[0] == "" {
			writeError(w, http.StatusBadRequest, "bad wait_ms")
			return
		}
		v, err := strconv.Atoi(vals[0])
		if err != nil || v < 0 || v > 30000 {
			writeError(w, http.StatusBadRequest, "bad wait_ms")
			return
		}
		waitMS = v
	}

	last, offs, sizes, notify := h.s.snapshot()
	if n > last {
		writeError(w, http.StatusGone, "n beyond the feed")
		return
	}
	if n == last && waitMS > 0 {
		deadline := time.Now().Add(time.Duration(waitMS) * time.Millisecond)
		timer := time.NewTimer(time.Until(deadline))
	waitLoop:
		for {
			select {
			case <-notify:
				last, offs, sizes, notify = h.s.snapshot()
				if n < last {
					break waitLoop
				}
			case <-timer.C:
				last, offs, sizes, notify = h.s.snapshot()
				break waitLoop
			case <-r.Context().Done():
				timer.Stop()
				return
			}
		}
		timer.Stop()
	}

	h.writeSince(w, n, limit, last, offs, sizes)
}

func (h *handler) writeSince(w http.ResponseWriter, n uint64, limit int, last uint64, offs []int64, sizes []uint32) {
	hi := n + uint64(limit)
	if hi < n || hi > last {
		hi = last
	}

	var first *change
	if n < hi {
		c, err := h.s.readChange(offs, sizes, n+1)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "read error")
			return
		}
		first = &c
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	bw := bufio.NewWriterSize(w, 32*1024)
	_, _ = bw.WriteString(`{"changes":[`)
	firstOut := true
	if first != nil {
		writeChangeJSON(bw, *first)
		firstOut = false
	}
	for m := n + 2; m <= hi; m++ {
		c, err := h.s.readChange(offs, sizes, m)
		if err != nil {
			break
		}
		if !firstOut {
			_ = bw.WriteByte(',')
		}
		firstOut = false
		writeChangeJSON(bw, c)
	}
	_, _ = bw.WriteString(`],"last":`)
	_, _ = bw.WriteString(strconv.FormatUint(last, 10))
	_, _ = bw.WriteString("}")
	_ = bw.Flush()
}

func writeChangeJSON(bw *bufio.Writer, c change) {
	type changeJSON struct {
		N    uint64  `json:"n"`
		ID   string  `json:"id"`
		Op   string  `json:"op"`
		Data *string `json:"data,omitempty"`
	}
	cj := changeJSON{N: c.n, ID: c.id}
	if c.op == opPut {
		s := string(c.data)
		cj.Op = "put"
		cj.Data = &s
	} else {
		cj.Op = "remove"
	}
	b, err := json.Marshal(cj)
	if err != nil {
		return
	}
	_, _ = bw.Write(b)
}
