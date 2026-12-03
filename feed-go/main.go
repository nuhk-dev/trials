package main

import (
	"bufio"
	"encoding/binary"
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

const maxBody = 1 << 20

func main() {
	port := os.Getenv("PORT")
	dir := os.Getenv("DATA_DIR")
	if dir == "" {
		dir = "."
	}
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(140 << 20)

	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}

	ready := make(chan struct{})
	var s *store
	h := &handler{ready: ready}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() {
		if err := srv.Serve(ln); err != nil {
			log.Fatalf("serve: %v", err)
		}
	}()

	s, err = openStore(dir)
	if err != nil {
		log.Fatalf("open: %v", err)
	}
	h.s = s
	go s.writer()
	close(ready)
	select {}
}

type handler struct {
	ready chan struct{}
	s     *store
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	select {
	case <-h.ready:
	case <-r.Context().Done():
		return
	}
	switch r.URL.Path {
	case "/put":
		if r.Method != http.MethodPost {
			writeErr(w, 405, "method not allowed")
			return
		}
		h.handlePut(w, r)
	case "/remove":
		if r.Method != http.MethodPost {
			writeErr(w, 405, "method not allowed")
			return
		}
		h.handleRemove(w, r)
	case "/since":
		if r.Method != http.MethodGet {
			writeErr(w, 405, "method not allowed")
			return
		}
		h.handleSince(w, r)
	default:
		writeErr(w, 404, "not found")
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, int) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, 413
		}
		return nil, 400
	}
	return body, 0
}

func validName(p *string) bool {
	if p == nil || *p == "" {
		return false
	}
	return utf8.RuneCountInString(*p) <= 200
}

func (h *handler) respondWrite(w http.ResponseWriter, resp writeResp) {
	switch resp.status {
	case 200:
		writeJSON(w, 200, map[string]uint64{"n": resp.n})
	case 404:
		writeErr(w, 404, "id does not exist")
	case 409:
		writeErr(w, 409, "key already used for a different request")
	case 507:
		writeErr(w, 507, "insufficient storage")
	default:
		writeErr(w, resp.status, "internal error")
	}
}

func (h *handler) handlePut(w http.ResponseWriter, r *http.Request) {
	body, st := readBody(w, r)
	if st != 0 {
		writeErr(w, st, "bad body")
		return
	}
	var in struct {
		ID   *string `json:"id"`
		Data *string `json:"data"`
		Key  *string `json:"key"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		writeErr(w, 400, "malformed json")
		return
	}
	if !validName(in.ID) || !validName(in.Key) || in.Data == nil {
		writeErr(w, 400, "invalid fields")
		return
	}
	if utf8.RuneCountInString(*in.Data) > 32768 {
		writeErr(w, 413, "data too long")
		return
	}
	resp := h.s.submit(&writeReq{op: opPut, id: *in.ID, key: *in.Key, data: *in.Data})
	h.respondWrite(w, resp)
}

func (h *handler) handleRemove(w http.ResponseWriter, r *http.Request) {
	body, st := readBody(w, r)
	if st != 0 {
		writeErr(w, st, "bad body")
		return
	}
	var in struct {
		ID  *string `json:"id"`
		Key *string `json:"key"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		writeErr(w, 400, "malformed json")
		return
	}
	if !validName(in.ID) || !validName(in.Key) {
		writeErr(w, 400, "invalid fields")
		return
	}
	resp := h.s.submit(&writeReq{op: opRemove, id: *in.ID, key: *in.Key})
	h.respondWrite(w, resp)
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

func (h *handler) handleSince(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if vs, ok := q["n"]; !ok || len(vs) == 0 {
		writeErr(w, 400, "n is required")
		return
	}
	n, err := strconv.ParseUint(q.Get("n"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad n")
		return
	}
	limit, ok := parseIntParam(q, "limit", 100, 1, 1000)
	if !ok {
		writeErr(w, 400, "bad limit")
		return
	}
	waitMs, ok := parseIntParam(q, "wait_ms", 0, 0, 30000)
	if !ok {
		writeErr(w, 400, "bad wait_ms")
		return
	}

	s := h.s
	s.mu.RLock()
	last := s.last
	ch := s.notify
	s.mu.RUnlock()
	if n > last {
		writeErr(w, 410, "n is above the highest number")
		return
	}
	if n == last && waitMs > 0 {
		t := time.NewTimer(time.Duration(waitMs) * time.Millisecond)
		select {
		case <-ch:
		case <-t.C:
		case <-r.Context().Done():
			t.Stop()
			return
		}
		t.Stop()
	}

	s.mu.RLock()
	last = s.last
	count := min(uint64(limit), last-n)
	var start, end int64
	if count > 0 {
		start = s.offsets[n]
		if n+count < last {
			end = s.offsets[n+count]
		} else {
			end = s.size
		}
	}
	s.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	bw := bufio.NewWriterSize(w, 32<<10)
	out := make([]byte, 0, 4096)
	out = append(out, `{"changes":[`...)
	if count > 0 {
		rd := bufio.NewReaderSize(io.NewSectionReader(s.f, start, end-start), 64<<10)
		var hdr [hdrSize]byte
		var pbuf []byte
		for i := uint64(0); i < count; i++ {
			if _, err := io.ReadFull(rd, hdr[:]); err != nil {
				panic(http.ErrAbortHandler)
			}
			plen := binary.LittleEndian.Uint32(hdr[0:4])
			if plen < fixedPayload || plen > maxPayload {
				panic(http.ErrAbortHandler)
			}
			if cap(pbuf) < int(plen) {
				pbuf = make([]byte, plen)
			}
			p := pbuf[:plen]
			if _, err := io.ReadFull(rd, p); err != nil {
				panic(http.ErrAbortHandler)
			}
			rc, ok := decodePayload(p)
			if !ok {
				panic(http.ErrAbortHandler)
			}
			if i > 0 {
				out = append(out, ',')
			}
			out = append(out, `{"n":`...)
			out = strconv.AppendUint(out, rc.n, 10)
			out = append(out, `,"id":`...)
			out = appendJSONString(out, rc.id)
			if rc.op == opPut {
				out = append(out, `,"op":"put","data":`...)
				out = appendJSONString(out, rc.data)
			} else {
				out = append(out, `,"op":"remove"`...)
			}
			out = append(out, '}')
			if _, err := bw.Write(out); err != nil {
				return
			}
			out = out[:0]
		}
	}
	out = append(out, `],"last":`...)
	out = strconv.AppendUint(out, last, 10)
	out = append(out, '}')
	if _, err := bw.Write(out); err != nil {
		return
	}
	_ = bw.Flush()
}

func appendJSONString(dst []byte, s []byte) []byte {
	const hex = "0123456789abcdef"
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c != '"' && c != '\\' {
			continue
		}
		dst = append(dst, s[start:i]...)
		switch c {
		case '"':
			dst = append(dst, '\\', '"')
		case '\\':
			dst = append(dst, '\\', '\\')
		case '\n':
			dst = append(dst, '\\', 'n')
		case '\r':
			dst = append(dst, '\\', 'r')
		case '\t':
			dst = append(dst, '\\', 't')
		default:
			dst = append(dst, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xf])
		}
		start = i + 1
	}
	dst = append(dst, s[start:]...)
	return append(dst, '"')
}
