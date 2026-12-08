package main

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"unicode/utf8"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// Server serves the HTTP JSON API and the fan-out WebSocket.
type Server struct {
	hub   *Hub
	hello string
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	srv := &Server{hub: newHub(), hello: generateHello()}
	httpSrv := &http.Server{
		Addr:              "127.0.0.1:" + port,
		ReadHeaderTimeout: 11 * second,
		Handler:           srv,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		srv.hub.terminateAll(codeShutdown) // 1001 for every socket
		srv.hub.wait()
		os.Exit(0)
	}()

	log.Printf("listening on 127.0.0.1:%s", port)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server: %v", err)
	}
}

// generateHello returns a per-process identity string, unique after every
// start, sent once on each opening handshake.
func generateHello() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// validUpgrade reports whether r is a WebSocket upgrade request.
func validUpgrade(r *http.Request) bool {
	if !strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
		return false
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return false
	}
	if r.Header.Get("Sec-WebSocket-Key") == "" {
		return false
	}
	return true
}

// acceptKey computes the RFC 6455 Sec-WebSocket-Accept value for key.
func acceptKey(key string) string {
	h := sha1.New()
	h.Write([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// ServeHTTP routes the JSON API.
func (srv *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/publish":
		srv.handlePublish(w, r)
	case "/stats":
		srv.handleStats(w, r)
	case "/ws":
		srv.handleWS(w, r)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func (srv *Server) handlePublish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		return
	}
	var msg struct {
		Topic string `json:"topic"`
		Data  string `json:"data"`
	}
	if err := json.Unmarshal(body, &msg); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !topicRe.MatchString(msg.Topic) {
		http.Error(w, "bad topic", http.StatusBadRequest)
		return
	}
	if utf8.RuneCountInString(msg.Data) > maxDataChars {
		http.Error(w, "data too large", http.StatusRequestEntityTooLarge)
		return
	}
	n := srv.hub.publish(msg.Topic, msg.Data)
	writeJSON(w, http.StatusOK, struct {
		N int `json:"n"`
	}{n})
}

func (srv *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	c, d := srv.hub.stats()
	writeJSON(w, http.StatusOK, struct {
		Clients int `json:"clients"`
		Dropped int `json:"dropped"`
	}{c, d})
}

func (srv *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !validUpgrade(r) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	h := w.Header()
	h.Set("Upgrade", "websocket")
	h.Set("Connection", "Upgrade")
	h.Set("Sec-WebSocket-Accept", acceptKey(r.Header.Get("Sec-WebSocket-Key")))
	w.WriteHeader(http.StatusSwitchingProtocols)

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack failed", http.StatusInternalServerError)
		return
	}
	wc, _, err := hj.Hijack()
	if err != nil {
		log.Printf("hijack: %v", err)
		return
	}
	c := newConn(srv.hub, wc)
	c.enqueue(encodeHello(srv.hello), 0) // hello is queued ahead of any data
	srv.hub.register(c)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
