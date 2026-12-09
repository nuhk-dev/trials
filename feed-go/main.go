package main

import (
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
	maxIDKeyLen = 200
	maxDataLen  = 32768
	maxBody     = 1 << 20
)

type Change struct {
	N    uint64  `json:"n"`
	ID   string  `json:"id"`
	Op   string  `json:"op"`
	Data *string `json:"data,omitempty"`
}

type app struct {
	store *Store
	mux   *http.ServeMux
}

func newApp(dir string) (*app, error) {
	st, err := openStore(dir)
	if err != nil {
		return nil, err
	}
	a := &app{store: st}
	mux := http.NewServeMux()
	mux.HandleFunc("/put", a.handlePut)
	mux.HandleFunc("/remove", a.handleRemove)
	mux.HandleFunc("/since", a.handleSince)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeStatus(w, 404)
	})
	a.mux = mux
	return a, nil
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	dir := os.Getenv("DATA_DIR")
	if dir == "" {
		dir = "."
	}
	a, err := newApp(dir)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer a.store.Close()
	srv := &http.Server{
		Addr:              "127.0.0.1:" + port,
		Handler:           a.mux,
		ReadHeaderTimeout: 15 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeStatus(w http.ResponseWriter, status int) {
	writeJSON(w, status, map[string]string{"error": http.StatusText(status)})
}

// decodeBody parses a JSON request body. It answers 413 when the body is
// absurdly large and 400 when it is malformed. Returns false after answering.
func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeStatus(w, 413)
		} else {
			writeStatus(w, 400)
		}
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		writeStatus(w, 400)
		return false
	}
	return true
}

func validShort(s string) bool {
	return s != "" && utf8.RuneCountInString(s) <= maxIDKeyLen
}

func (a *app) handlePut(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeStatus(w, 405)
		return
	}
	var body struct {
		ID   *string `json:"id"`
		Data *string `json:"data"`
		Key  *string `json:"key"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	if body.ID == nil || body.Data == nil || body.Key == nil ||
		!validShort(*body.ID) || !validShort(*body.Key) {
		writeStatus(w, 400)
		return
	}
	if utf8.RuneCountInString(*body.Data) > maxDataLen {
		writeStatus(w, 413)
		return
	}
	resp := a.store.submit(opPut, *body.ID, *body.Key, *body.Data, reqHash("put", *body.ID, *body.Data))
	switch resp.status {
	case 200:
		writeJSON(w, 200, map[string]uint64{"n": resp.n})
	case 507:
		writeStatus(w, 507)
	default:
		writeStatus(w, resp.status)
	}
}

func (a *app) handleRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeStatus(w, 405)
		return
	}
	var body struct {
		ID  *string `json:"id"`
		Key *string `json:"key"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	if body.ID == nil || body.Key == nil || !validShort(*body.ID) || !validShort(*body.Key) {
		writeStatus(w, 400)
		return
	}
	resp := a.store.submit(opRemove, *body.ID, *body.Key, "", reqHash("remove", *body.ID, ""))
	switch resp.status {
	case 200:
		writeJSON(w, 200, map[string]uint64{"n": resp.n})
	case 507:
		writeStatus(w, 507)
	default:
		writeStatus(w, resp.status)
	}
}

func (a *app) handleSince(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeStatus(w, 405)
		return
	}
	q := r.URL.Query()
	ns, ok := q["n"]
	if !ok || len(ns) == 0 {
		writeStatus(w, 400)
		return
	}
	n, err := strconv.ParseInt(ns[0], 10, 64)
	if err != nil || n < 0 {
		writeStatus(w, 400)
		return
	}
	limit := 100
	if v := q.Get("limit"); v != "" {
		limit, err = strconv.Atoi(v)
		if err != nil || limit < 1 || limit > 1000 {
			writeStatus(w, 400)
			return
		}
	}
	wait := time.Duration(0)
	if v := q.Get("wait_ms"); v != "" {
		ms, err := strconv.Atoi(v)
		if err != nil || ms < 0 || ms > 30000 {
			writeStatus(w, 400)
			return
		}
		wait = time.Duration(ms) * time.Millisecond
	}
	changes, last, status := a.store.since(n, limit, wait)
	switch status {
	case 200:
		writeJSON(w, 200, map[string]any{"changes": changes, "last": last})
	case 410:
		writeStatus(w, 410)
	default:
		writeStatus(w, 500)
	}
}
