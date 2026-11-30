package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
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

var errTooLarge = errors.New("body too large")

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
		methodNotAllowed(w, "POST")
		return
	}
	var req struct {
		ID   *string `json:"id"`
		Data *string `json:"data"`
		Key  *string `json:"key"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		if errors.Is(err, errTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "data too long")
			return
		}
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	if req.ID == nil || req.Key == nil {
		writeError(w, http.StatusBadRequest, "missing id or key")
		return
	}
	id, key := *req.ID, *req.Key
	data := ""
	if req.Data != nil {
		data = *req.Data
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
		methodNotAllowed(w, "POST")
		return
	}
	var req struct {
		ID  *string `json:"id"`
		Key *string `json:"key"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		if errors.Is(err, errTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	if req.ID == nil || req.Key == nil {
		writeError(w, http.StatusBadRequest, "missing id or key")
		return
	}
	id, key := *req.ID, *req.Key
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
		methodNotAllowed(w, "GET")
		return
	}
	q := r.URL.Query()

	nv, ok := q["n"]
	if !ok || len(nv) == 0 {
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
		if len(lv) == 0 {
			writeError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		l, err := strconv.Atoi(lv[0])
		if err != nil || l < 1 || l > maxLimit {
			writeError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = l
	}

	waitMS := 0
	if wv, ok := q["wait_ms"]; ok {
		if len(wv) == 0 {
			writeError(w, http.StatusBadRequest, "invalid wait_ms")
			return
		}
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

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return errTooLarge
		}
		return err
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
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
