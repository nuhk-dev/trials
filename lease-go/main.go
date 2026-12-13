package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"time"
)

const maxBody = 64 << 10 // 64 KiB

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		log.Fatal("PORT not set")
	}
	dir := os.Getenv("DATA_DIR")
	if dir == "" {
		log.Fatal("DATA_DIR not set")
	}
	st, err := OpenStore(dir)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer st.Close()

	srv := &http.Server{
		Addr:              "127.0.0.1:" + port,
		Handler:           routes(st),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("listening on 127.0.0.1:%s", port)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}

func routes(st *Store) *http.ServeMux {
	m := http.NewServeMux()
	m.HandleFunc("POST /acquire", func(w http.ResponseWriter, r *http.Request) {
		var q acquireReq
		if !decode(w, r, &q) {
			return
		}
		cam, ok1 := strCheck(q.Camera)
		hol, ok2 := strCheck(q.Holder)
		ttl, ok3 := numCheck(q.TTL, 1, 86400000)
		if !(ok1 && ok2 && ok3) {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		tok, cur, ok, err := st.Acquire(cam, hol, ttl)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !ok {
			writeJSON(w, http.StatusConflict, struct {
				Holder string `json:"holder"`
			}{cur})
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Token uint64 `json:"token"`
		}{tok})
	})
	m.HandleFunc("POST /renew", func(w http.ResponseWriter, r *http.Request) {
		var q renewReq
		if !decode(w, r, &q) {
			return
		}
		cam, ok1 := strCheck(q.Camera)
		hol, ok2 := strCheck(q.Holder)
		tok, ok3 := numCheck(q.Token, 1, 1<<62)
		ttl, ok4 := numCheck(q.TTL, 1, 86400000)
		if !(ok1 && ok2 && ok3 && ok4) {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		ok, err := st.Renew(cam, hol, uint64(tok), ttl)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		status := http.StatusOK
		if !ok {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]any{})
	})
	m.HandleFunc("POST /release", func(w http.ResponseWriter, r *http.Request) {
		var q releaseReq
		if !decode(w, r, &q) {
			return
		}
		cam, ok1 := strCheck(q.Camera)
		hol, ok2 := strCheck(q.Holder)
		tok, ok3 := numCheck(q.Token, 1, 1<<62)
		if !(ok1 && ok2 && ok3) {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		ok, err := st.Release(cam, hol, uint64(tok))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		status := http.StatusOK
		if !ok {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]any{})
	})
	m.HandleFunc("GET /lease", func(w http.ResponseWriter, r *http.Request) {
		cam := r.URL.Query().Get("camera")
		if cam == "" || len(cam) > 200 {
			http.Error(w, "bad camera", http.StatusBadRequest)
			return
		}
		hol, tok, ok := st.Lease(cam)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{})
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Holder string `json:"holder"`
			Token  uint64 `json:"token"`
		}{hol, tok})
	})
	m.HandleFunc("POST /write", func(w http.ResponseWriter, r *http.Request) {
		var q writeReq
		if !decode(w, r, &q) {
			return
		}
		cam, ok1 := strCheck(q.Camera)
		tok, ok2 := numCheck(q.Token, 1, 1<<62)
		if !(ok1 && ok2) {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if !st.CanWrite(cam, uint64(tok)) {
			writeJSON(w, http.StatusConflict, map[string]any{})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{})
	})
	return m
}

// ---------- request encoding ----------

// jnum keeps the raw JSON literal of a number field, so a quoted "60"
// (a string, not a whole number) can be rejected.
type jnum struct{ raw string }

func (j *jnum) UnmarshalJSON(b []byte) error {
	*j = jnum{raw: string(b)}
	return nil
}

type acquireReq struct {
	Camera *string `json:"camera"`
	Holder *string `json:"holder"`
	TTL    *jnum   `json:"ttl_ms"`
}
type renewReq struct {
	Camera *string `json:"camera"`
	Holder *string `json:"holder"`
	Token  *jnum   `json:"token"`
	TTL    *jnum   `json:"ttl_ms"`
}
type releaseReq struct {
	Camera *string `json:"camera"`
	Holder *string `json:"holder"`
	Token  *jnum   `json:"token"`
}
type writeReq struct {
	Camera *string `json:"camera"`
	Token  *jnum   `json:"token"`
	Seq    *jnum   `json:"seq"` // accepted, ignored
}

// decode reads the whole body, enforcing 413 over 64 KiB, then parses JSON.
// Reports success; on failure the status is already written.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return false
	}
	if len(body) > maxBody {
		w.Header().Set("Connection", "close") // allowed by the brief
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(v); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return false
	}
	return true
}

// strCheck validates camera/holder: non-empty, at most 200 chars.
func strCheck(p *string) (string, bool) {
	if p == nil || *p == "" || len(*p) > 200 {
		return "", false
	}
	return *p, true
}

var intRe = regexp.MustCompile(`^-?[0-9]+$`)

// numCheck validates a JSON whole number in [lo, hi]; strings, floats and
// exponents are rejected.
func numCheck(n *jnum, lo, hi int64) (int64, bool) {
	if n == nil || !intRe.MatchString(n.raw) {
		return 0, false
	}
	v, err := strconv.ParseInt(n.raw, 10, 64)
	if err != nil || v < lo || v > hi {
		return 0, false
	}
	return v, true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
