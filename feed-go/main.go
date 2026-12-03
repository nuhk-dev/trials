package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"runtime/debug"
	"strconv"
	"time"
	"unicode/utf8"
)

const (
	maxBody     = 1 << 20
	maxNameLen  = 200
	maxDataLen  = 32768
	maxLimit    = 1000
	defLimit    = 100
	maxWaitMs   = 30000
)

type server struct {
	st *Store
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		status = http.StatusInternalServerError
		b.Reset()
		b.WriteString(`{"error":"encode"}` + "\n")
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Length", strconv.Itoa(b.Len()))
	w.WriteHeader(status)
	_, _ = w.Write(b.Bytes())
}

func writeErr(w http.ResponseWriter, status int) {
	writeJSON(w, status, map[string]string{"error": http.StatusText(status)})
}

func (h *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/put":
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed)
			return
		}
		h.write(w, r, opPut)
	case "/remove":
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed)
			return
		}
		h.write(w, r, opRemove)
	case "/since":
		if r.Method != http.MethodGet {
			writeErr(w, http.StatusMethodNotAllowed)
			return
		}
		h.since(w, r)
	default:
		writeErr(w, http.StatusNotFound)
	}
}

// readObject reads the body as one JSON object. Returns a status code != 0 on failure.
func readObject(r *http.Request) (map[string]json.RawMessage, int) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		return nil, http.StatusBadRequest
	}
	if len(body) > maxBody {
		return nil, http.StatusRequestEntityTooLarge
	}
	var m map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, http.StatusBadRequest
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, http.StatusBadRequest
	}
	return m, 0
}

func getString(m map[string]json.RawMessage, name string) (string, bool) {
	raw, ok := m[name]
	if !ok {
		return "", false
	}
	var s *string
	if err := json.Unmarshal(raw, &s); err != nil || s == nil {
		return "", false
	}
	return *s, true
}

func validName(s string) bool {
	return s != "" && utf8.RuneCountInString(s) <= maxNameLen
}

func (h *server) write(w http.ResponseWriter, r *http.Request, op byte) {
	m, code := readObject(r)
	if code != 0 {
		writeErr(w, code)
		return
	}
	id, ok1 := getString(m, "id")
	key, ok2 := getString(m, "key")
	if !ok1 || !ok2 || !validName(id) || !validName(key) {
		writeErr(w, http.StatusBadRequest)
		return
	}
	var data string
	if op == opPut {
		d, ok := getString(m, "data")
		if !ok {
			writeErr(w, http.StatusBadRequest)
			return
		}
		if utf8.RuneCountInString(d) > maxDataLen {
			writeErr(w, http.StatusRequestEntityTooLarge)
			return
		}
		data = d
	}
	res := h.st.Submit(&writeReq{op: op, id: id, key: key, data: data})
	if res.status == http.StatusOK {
		writeJSON(w, http.StatusOK, map[string]uint64{"n": res.n})
		return
	}
	writeErr(w, res.status)
}

func parseIntParam(q map[string][]string, name string, def, lo, hi int64) (int64, bool) {
	vs, ok := q[name]
	if !ok || len(vs) == 0 {
		return def, true
	}
	v, err := strconv.ParseInt(vs[0], 10, 64)
	if err != nil || v < lo || v > hi {
		return 0, false
	}
	return v, true
}

type sinceOut struct {
	Changes []changeOut `json:"changes"`
	Last    uint64      `json:"last"`
}

func (h *server) since(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	nv, ok := q["n"]
	if !ok || len(nv) == 0 {
		writeErr(w, http.StatusBadRequest)
		return
	}
	n, err := strconv.ParseUint(nv[0], 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest)
		return
	}
	limit, ok := parseIntParam(q, "limit", defLimit, 1, maxLimit)
	if !ok {
		writeErr(w, http.StatusBadRequest)
		return
	}
	waitMs, ok := parseIntParam(q, "wait_ms", 0, 0, maxWaitMs)
	if !ok {
		writeErr(w, http.StatusBadRequest)
		return
	}

	var tc <-chan time.Time
	if waitMs > 0 {
		t := time.NewTimer(time.Duration(waitMs) * time.Millisecond)
		defer t.Stop()
		tc = t.C
	}
	for {
		last, ch := h.st.state()
		if n > last {
			writeErr(w, http.StatusGone)
			return
		}
		if n < last || tc == nil {
			break
		}
		select {
		case <-ch:
		case <-tc:
			tc = nil
		case <-r.Context().Done():
			return
		}
	}

	changes, last, err := h.st.Since(n, int(limit))
	if err != nil {
		if errors.Is(err, errGone) {
			writeErr(w, http.StatusGone)
			return
		}
		writeErr(w, http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, sinceOut{Changes: changes, Last: last})
}

func main() {
	debug.SetMemoryLimit(120 << 20)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	dir := os.Getenv("DATA_DIR")
	if dir == "" {
		dir = "."
	}

	// Listen first so connections queue while the log is being scanned.
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	st, err := openStore(dir)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	srv := &http.Server{
		Handler:           &server{st: st},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      75 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	if err := srv.Serve(ln); err != nil {
		log.Fatalf("serve: %v", err)
	}
}
