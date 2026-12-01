package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"
	"unicode/utf8"
)

const (
	maxIDChars   = 200
	maxKeyChars  = 200
	maxDataChars = 32768
	maxBodyBytes = 1 << 20

	defaultLimit = 100
	maxLimit     = 1000
	maxWaitMS    = 30000
)

var (
	errTooLarge = errors.New("body too large")
	errBadBody  = errors.New("malformed body")
)

type app struct {
	st *store
}

func main() {
	port := os.Getenv("PORT")
	dir := os.Getenv("DATA_DIR")
	if port == "" || dir == "" {
		log.Fatal("PORT and DATA_DIR must be set")
	}

	st := openStore(dir)
	go st.run()

	srv := &http.Server{
		Addr:              "127.0.0.1:" + port,
		Handler:           &app{st: st},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		// Never let protocol-level error logging block on an unread stderr.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/put":
		a.handlePut(w, r)
	case "/remove":
		a.handleRemove(w, r)
	case "/since":
		a.handleSince(w, r)
	default:
		writeError(w, http.StatusNotFound, "not found")
	}
}

func (a *app) handlePut(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	body, err := readBody(w, r)
	if err != nil {
		if errors.Is(err, errTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	obj, err := decodeObject(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	idRaw, okID := obj["id"]
	keyRaw, okKey := obj["key"]
	dataRaw, okData := obj["data"]
	if !okID || !okKey || !okData {
		writeError(w, http.StatusBadRequest, "missing field")
		return
	}
	id, ok := jsonString(idRaw)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	key, ok := jsonString(keyRaw)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid key")
		return
	}
	data, ok := jsonString(dataRaw)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid data")
		return
	}
	if id == "" || key == "" ||
		utf8.RuneCountInString(id) > maxIDChars ||
		utf8.RuneCountInString(key) > maxKeyChars {
		writeError(w, http.StatusBadRequest, "invalid id or key")
		return
	}
	if utf8.RuneCountInString(data) > maxDataChars {
		writeError(w, http.StatusRequestEntityTooLarge, "data too long")
		return
	}

	res := a.st.submit(&request{
		op:      opPut,
		id:      id,
		data:    data,
		key:     key,
		idHash:  sha256.Sum256([]byte(id)),
		keyHash: sha256.Sum256([]byte(key)),
		fp:      fingerprint(opPut, id, data),
	})
	switch res.status {
	case http.StatusOK:
		writeJSON(w, http.StatusOK, struct {
			N int64 `json:"n"`
		}{res.n})
	case http.StatusConflict:
		writeError(w, http.StatusConflict, "key conflict")
	case http.StatusInsufficientStorage:
		writeError(w, http.StatusInsufficientStorage, "disk full")
	default:
		writeError(w, res.status, "error")
	}
}

func (a *app) handleRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	body, err := readBody(w, r)
	if err != nil {
		// A remove has no data-size rule, so any unreadable body is malformed.
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	obj, err := decodeObject(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	idRaw, okID := obj["id"]
	keyRaw, okKey := obj["key"]
	if !okID || !okKey {
		writeError(w, http.StatusBadRequest, "missing field")
		return
	}
	id, ok := jsonString(idRaw)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	key, ok := jsonString(keyRaw)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid key")
		return
	}
	if id == "" || key == "" ||
		utf8.RuneCountInString(id) > maxIDChars ||
		utf8.RuneCountInString(key) > maxKeyChars {
		writeError(w, http.StatusBadRequest, "invalid id or key")
		return
	}

	res := a.st.submit(&request{
		op:      opRemove,
		id:      id,
		key:     key,
		idHash:  sha256.Sum256([]byte(id)),
		keyHash: sha256.Sum256([]byte(key)),
		fp:      fingerprint(opRemove, id, ""),
	})
	switch res.status {
	case http.StatusOK:
		writeJSON(w, http.StatusOK, struct {
			N int64 `json:"n"`
		}{res.n})
	case http.StatusNotFound:
		writeError(w, http.StatusNotFound, "no such id")
	case http.StatusConflict:
		writeError(w, http.StatusConflict, "key conflict")
	case http.StatusInsufficientStorage:
		writeError(w, http.StatusInsufficientStorage, "disk full")
	default:
		writeError(w, res.status, "error")
	}
}

func (a *app) handleSince(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}

	// Parse the raw query ourselves so malformed escapes and duplicate or
	// unknown parameters are rejected instead of silently ignored.
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "malformed query")
		return
	}
	for k, v := range q {
		switch k {
		case "n", "limit", "wait_ms":
			if len(v) != 1 {
				writeError(w, http.StatusBadRequest, "duplicate parameter")
				return
			}
		default:
			writeError(w, http.StatusBadRequest, "unknown parameter")
			return
		}
	}

	nv, ok := q["n"]
	if !ok {
		writeError(w, http.StatusBadRequest, "n is required")
		return
	}
	n, err := strconv.ParseInt(nv[0], 10, 64)
	if err != nil || n < 0 {
		writeError(w, http.StatusBadRequest, "invalid n")
		return
	}

	limit := defaultLimit
	if lv, ok := q["limit"]; ok {
		l, err := strconv.Atoi(lv[0])
		if err != nil || l < 1 || l > maxLimit {
			writeError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = l
	}

	waitMS := 0
	if wv, ok := q["wait_ms"]; ok {
		ms, err := strconv.Atoi(wv[0])
		if err != nil || ms < 0 || ms > maxWaitMS {
			writeError(w, http.StatusBadRequest, "invalid wait_ms")
			return
		}
		waitMS = ms
	}

	deadline := time.Now().Add(time.Duration(waitMS) * time.Millisecond)
	for {
		a.st.mu.RLock()
		last := a.st.last
		ch := a.st.notify
		a.st.mu.RUnlock()

		if n > last {
			writeError(w, http.StatusGone, "n beyond feed")
			return
		}
		if last > n || waitMS == 0 {
			break
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		t := time.NewTimer(rem)
		select {
		case <-ch:
			if !t.Stop() {
				<-t.C
			}
		case <-t.C:
		case <-r.Context().Done():
			t.Stop()
			return
		}
	}

	a.st.mu.RLock()
	last := a.st.last
	count := 0
	if last > n {
		count = int(last - n)
		if count > limit {
			count = limit
		}
	}
	offs := make([]int64, count)
	sizes := make([]int32, count)
	copy(offs, a.st.offsets[int(n):int(n)+count])
	copy(sizes, a.st.sizes[int(n):int(n)+count])
	a.st.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	bw := bufio.NewWriterSize(w, 64*1024)
	_, _ = bw.WriteString(`{"changes":[`)
	for i := 0; i < count; i++ {
		op, nn, id, data, err := a.st.readRecord(offs[i], sizes[i])
		if err != nil {
			log.Printf("read committed record: %v", err)
			break
		}
		if i > 0 {
			_ = bw.WriteByte(',')
		}
		idJSON, _ := json.Marshal(id)
		_, _ = bw.WriteString(`{"n":`)
		_, _ = bw.WriteString(strconv.FormatInt(nn, 10))
		_, _ = bw.WriteString(`,"id":`)
		_, _ = bw.Write(idJSON)
		if op == opPut {
			dataJSON, _ := json.Marshal(data)
			_, _ = bw.WriteString(`,"op":"put","data":`)
			_, _ = bw.Write(dataJSON)
			_ = bw.WriteByte('}')
		} else {
			_, _ = bw.WriteString(`,"op":"remove"}`)
		}
	}
	_, _ = bw.WriteString(`],"last":`)
	_, _ = bw.WriteString(strconv.FormatInt(last, 10))
	_ = bw.WriteByte('}')
	_ = bw.Flush()
}

// readBody reads the whole request body, rejecting anything over the limit or
// that is not valid UTF-8 (JSON text must be UTF-8; Go's decoder would
// otherwise silently replace invalid bytes with U+FFFD and accept them).
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	if r.ContentLength > maxBodyBytes {
		w.Header().Set("Connection", "close")
		return nil, errTooLarge
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			w.Header().Set("Connection", "close")
			return nil, errTooLarge
		}
		return nil, errBadBody
	}
	if !utf8.Valid(data) {
		return nil, errBadBody
	}
	return data, nil
}

// decodeObject requires exactly one JSON object with no trailing data.
func decodeObject(data []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	var obj map[string]json.RawMessage
	if err := dec.Decode(&obj); err != nil {
		return nil, errBadBody
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errBadBody
	}
	if obj == nil {
		return nil, errBadBody
	}
	return obj, nil
}

// jsonString returns the value only if raw is a JSON string. A JSON null,
// number, boolean, array or object is rejected (null unmarshals into *string
// as nil rather than failing).
func jsonString(raw json.RawMessage) (string, bool) {
	var p *string
	if err := json.Unmarshal(raw, &p); err != nil || p == nil {
		return "", false
	}
	return *p, true
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
	}{msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}
