package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
	"unicode/utf8"
)

const maxPublishBody = 1 << 20

type publishReq struct {
	Topic *string `json:"topic"`
	Data  *string `json:"data"`
}

type publishResp struct {
	N uint64 `json:"n"`
}

type statsResp struct {
	Clients int    `json:"clients"`
	Dropped uint64 `json:"dropped"`
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)

	h := newHub()
	srv := &http.Server{
		Addr:              "127.0.0.1:" + port,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	listener, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		os.Exit(1)
	}
	go func() {
		_ = srv.Serve(listener)
	}()

	<-sig

	h.shutdown()
	_ = srv.Close()
	_ = listener.Close()
	h.wait(2500 * time.Millisecond)
	os.Exit(0)
}

func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/publish":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		h.handlePublish(w, r)
	case "/stats":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		clients, dropped := h.stats()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(statsResp{Clients: clients, Dropped: dropped})
	case "/ws":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		h.handleWS(w, r)
	default:
		http.NotFound(w, r)
	}
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func (h *Hub) handlePublish(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxPublishBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	var req publishReq
	if err := dec.Decode(&req); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "bad request", http.StatusBadRequest)
		}
		return
	}

	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "bad request", http.StatusBadRequest)
		}
		return
	}

	if req.Topic == nil || req.Data == nil || !validTopic(*req.Topic) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if utf8.RuneCountInString(*req.Data) > 16384 {
		http.Error(w, "data too large", http.StatusRequestEntityTooLarge)
		return
	}

	n := h.publish(*req.Topic, *req.Data)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(publishResp{N: n})
}

func (h *Hub) handleWS(w http.ResponseWriter, r *http.Request) {
	key, ok := upgradeKey(r)
	if !ok {
		http.Error(w, "bad websocket upgrade", http.StatusBadRequest)
		return
	}

	h.mu.Lock()
	shuttingDown := h.shuttingDown
	h.mu.Unlock()
	if shuttingDown {
		http.Error(w, "shutting down", http.StatusServiceUnavailable)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hijacker.Hijack()
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))

	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + acceptKey(key) + "\r\n\r\n"
	if _, err := brw.WriteString(resp); err != nil {
		_ = conn.Close()
		return
	}
	if err := brw.Flush(); err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetWriteDeadline(time.Time{})

	h.newClient(conn, brw.Reader)
}
