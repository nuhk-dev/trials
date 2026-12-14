package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"
)

const (
	maxDataChars  = 16384
	maxMsgBytes   = 4096 // per WebSocket message from a client
	maxTopics     = 200
	maxQueueMsgs  = 1000
	maxQueueBytes = 1 << 20
	writeDeadline = 5 * time.Second
)

var topicRe = regexp.MustCompile(`^[a-z0-9.-]{1,60}$`)

type server struct {
	h     *hub
	hello string
	up    websocket.Upgrader
}

func newServer() *server {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("rand: %v", err)
	}
	return &server{
		h:     newHub(),
		hello: hex.EncodeToString(b),
		up: websocket.Upgrader{
			ReadBufferSize:  1024,
			WriteBufferSize: 4096,
			CheckOrigin:     func(r *http.Request) bool { return true },
		},
	}
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /publish", s.handlePublish)
	mux.HandleFunc("GET /stats", s.handleStats)
	mux.HandleFunc("GET /ws", s.handleWS)
	return mux
}

type publishReq struct {
	Topic *string `json:"topic"`
	Data  *string `json:"data"`
}

func (s *server) handlePublish(w http.ResponseWriter, r *http.Request) {
	var req publishReq
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<23))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() {
		writeErr(w, http.StatusBadRequest, "malformed json")
		return
	}
	if req.Topic == nil || req.Data == nil || !topicRe.MatchString(*req.Topic) {
		writeErr(w, http.StatusBadRequest, "invalid topic")
		return
	}
	if utf8.RuneCountInString(*req.Data) > maxDataChars {
		writeErr(w, http.StatusRequestEntityTooLarge, "data too long")
		return
	}
	n := s.h.publish(*req.Topic, *req.Data)
	writeJSON(w, map[string]int64{"n": n})
}

func (s *server) handleStats(w http.ResponseWriter, r *http.Request) {
	clients, dropped := s.h.stats()
	writeJSON(w, map[string]int64{"clients": clients, "dropped": dropped})
}

func (s *server) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := s.up.Upgrade(w, r, nil)
	if err != nil {
		return // Upgrade wrote the 400 response
	}
	c := newClient(s.h, conn)
	s.h.add(c)
	conn.SetWriteDeadline(time.Now().Add(writeDeadline))
	if err := conn.WriteMessage(websocket.TextMessage, encodeHello(s.hello)); err != nil {
		conn.Close()
		s.h.drop(c)
		return
	}
	go c.writeLoop()
	go c.readLoop()
	go c.pingLoop()
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	s := newServer()
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	srv := &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()
	log.Printf("listening on 127.0.0.1:%s", port)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig
	log.Printf("shutting down")
	s.h.closeAll(websocket.CloseGoingAway, "server shutting down")
	srv.Close()
	time.Sleep(1200 * time.Millisecond) // let writers flush close frames
	os.Exit(0)
}
