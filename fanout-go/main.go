package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	maxDataChars = 16384
	maxBodyBytes = 1 << 20
)

var topicRe = regexp.MustCompile(`^[a-z0-9.\-]{1,60}$`)

// requestReadTimeout bounds rule 9: a connection that has not finished its
// HTTP request within 10 s is closed, whether it stalls before sending any
// byte, mid-header, or mid-body. ReadHeaderTimeout alone resets the deadline
// once the headers are in, so a stalled body would hang the handler forever;
// ReadTimeout covers the whole request including the body, and IdleTimeout
// (not ReadTimeout) keeps governing keep-alive waits between requests.
const requestReadTimeout = 10 * time.Second

func newHTTPServer(h *hub) *http.Server {
	return &http.Server{
		Handler:           h.handler(),
		ReadHeaderTimeout: requestReadTimeout,
		ReadTimeout:       requestReadTimeout,
		IdleTimeout:       120 * time.Second,
	}
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	h := newHub()
	srv := newHTTPServer(h)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("serve: %v", err)
		}
	}()
	log.Printf("listening on %s, E=%s", ln.Addr(), h.e)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	<-ctx.Done()
	stop()
	log.Printf("shutting down")
	h.shutdownAll()
	srv.Close()
	os.Exit(0)
}

type publishReq struct {
	Topic string  `json:"topic"`
	Data  *string `json:"data"`
}

func (h *hub) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/publish", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			httpErr(w, http.StatusMethodNotAllowed)
			return
		}
		h.handlePublish(w, r)
	})
	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			httpErr(w, http.StatusMethodNotAllowed)
			return
		}
		h.handleStats(w)
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			httpErr(w, http.StatusMethodNotAllowed)
			return
		}
		h.handleWS(w, r)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		httpErr(w, http.StatusNotFound)
	})
	return mux
}

func httpErr(w http.ResponseWriter, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	w.Write([]byte(`{"error":"` + http.StatusText(code) + `"}`))
}

func (h *hub) handlePublish(w http.ResponseWriter, r *http.Request) {
	// Belt for rule 9 on top of Server.ReadTimeout: the body must not be
	// able to stall this handler past the request window. Without this, a
	// client that sends headers and then stops mid-body holds the
	// connection open forever.
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(requestReadTimeout))
	var req publishReq
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err := dec.Decode(&req); err != nil {
		httpErr(w, http.StatusBadRequest)
		return
	}
	if req.Data == nil || !topicRe.MatchString(req.Topic) {
		httpErr(w, http.StatusBadRequest)
		return
	}
	if utf8.RuneCountInString(*req.Data) > maxDataChars {
		httpErr(w, http.StatusRequestEntityTooLarge)
		return
	}
	n := h.publish(req.Topic, *req.Data)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(struct {
		N uint64 `json:"n"`
	}{n})
}

func (h *hub) handleStats(w http.ResponseWriter) {
	clients, dropped := h.stats()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(struct {
		Clients int    `json:"clients"`
		Dropped int    `json:"dropped"`
	}{clients, dropped})
}
