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

// sndbufListener pins the send buffer of accepted TCP connections.
// SO_SNDBUF alone is not enough: the kernel auto-tunes it upward for
// fast paths (observed 2.5 MB queued to a stalled 4 KB client).
// TCP_NOTSENT_LOWAT disables the auto-tuning and makes send() block at
// the pinned size, so bytes a stalled client cannot read pile up in the
// server's counted queue where the slow-client limits act, and the
// close frame queued behind a slow client's prefix reaches it within
// the 2 s close deadline.
type sndbufListener struct {
	net.Listener
	n int
}

func (l sndbufListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetWriteBuffer(l.n)
		if rc, err := tc.SyscallConn(); err == nil {
			rc.Control(func(fd uintptr) {
				// TCP_NOTSENT_LOWAT (25): send() blocks beyond the low
				// watermark and kernel buffer auto-tuning stops.
				syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, 25, l.n/2)
			})
		}
	}
	return c, nil
}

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
		// Small send buffers: data a stalled client cannot read piles up
		// in the server's counted queue (where the slow-client limits act)
		// instead of the kernel, and the close frame queued behind a slow
		// client's prefix reaches it within the 2 s close deadline.
		if err := srv.Serve(sndbufListener{Listener: ln, n: 16384}); err != nil && err != http.ErrServerClosed {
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
