package main

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"sync"
	"time"
)

var errNoLog = errors.New("no log file")

// idRe matches the allowed hold ids and camera names.
var idRe = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

type policyIn struct {
	Reserve json.Number          `json:"reserve"`
	Cameras map[string]camInRule `json:"cameras"`
}

type camInRule struct {
	Min json.Number `json:"min"`
	Max json.Number `json:"max"`
}

type holdIn struct {
	ID     string      `json:"id"`
	Camera string      `json:"camera"`
	From   json.Number `json:"from"`
	To     json.Number `json:"to"`
}

type holdResp struct {
	Holds []hold `json:"holds"`
}

type statusResp struct {
	State    string `json:"state"`
	Free     int64  `json:"free"`
	Segments int    `json:"segments"`
	Bytes    int64  `json:"bytes"`
	Held     int    `json:"held"`
}

// snapshot is the last computed view of the video disk.
type snapshot struct {
	free     int64
	segments int
	bytes    int64
	held     int
	at       time.Time
}

type server struct {
	store     *store
	videoDir  string
	clockFile string
	freeFn    func() int64

	mu      sync.Mutex
	snap    snapshot
	hasSnap bool
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	videoDir := os.Getenv("VIDEO_DIR")
	stateDir := os.Getenv("STATE_DIR")
	clockFile := os.Getenv("CLOCK_FILE")

	if stateDir != "" {
		os.MkdirAll(stateDir, 0o755)
	}

	st := newStore(stateDir)
	st.load()

	srv := &server{store: st, videoDir: videoDir, clockFile: clockFile, freeFn: vfsFree}
	go srv.loop()

	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		log.Printf("listen: %v", err)
		return
	}
	log.Printf("listening on 127.0.0.1:%s", port)
	if err := http.Serve(ln, srv); err != nil {
		log.Printf("serve: %v", err)
	}
}

func (s *server) loop() {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for range ticker.C {
		s.refresh()
	}
}

func (s *server) refresh() {
	seg, free := s.scan()

	s.store.mu.Lock()
	damaged := s.store.damaged
	hasPolicy := s.store.hasPolicy
	var pol *persistedPolicy
	var holds map[string]*hold
	if !damaged && hasPolicy {
		pol = s.store.policy
		holds = make(map[string]*hold, len(s.store.holds))
		for k, v := range s.store.holds {
			holds[k] = v
		}
	}
	s.store.mu.Unlock()

	var heldCount int
	if !damaged && hasPolicy {
		heldCount = countHeld(seg, holds)
	}

	snap := snapshot{free: free, segments: len(seg), held: heldCount, at: time.Now()}
	for i := range seg {
		snap.bytes += seg[i].size
	}
	s.mu.Lock()
	s.snap = snap
	s.hasSnap = true
	s.mu.Unlock()

	if !damaged && hasPolicy {
		s.runDeletion(seg, free, pol, holds)
	}
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/policy":
		if r.Method == http.MethodPut {
			s.putPolicy(w, r)
		} else {
			respond(w, http.StatusMethodNotAllowed)
		}
	case "/status":
		if r.Method == http.MethodGet {
			s.getStatus(w, r)
		} else {
			respond(w, http.StatusMethodNotAllowed)
		}
	case "/holds":
		if r.Method == http.MethodGet {
			s.getHolds(w, r)
		} else {
			respond(w, http.StatusMethodNotAllowed)
		}
	case "/hold":
		if r.Method == http.MethodPut {
			s.putHold(w, r)
		} else {
			respond(w, http.StatusMethodNotAllowed)
		}
	case strings.HasPrefix(r.URL.Path, "/hold/"):
		id := r.URL.Path[len("/hold/"):]
		if id == "" || strings.ContainsRune(id, '/') {
			respond(w, http.StatusNotFound)
			return
		}
		if r.Method == http.MethodDelete {
			s.deleteHold(w, r, id)
		} else {
			respond(w, http.StatusMethodNotAllowed)
		}
	default:
		respond(w, http.StatusNotFound)
	}
}

func (s *server) putPolicy(w http.ResponseWriter, r *http.Request) {
	var in policyIn
	dec := json.NewDecoder(r.Body)
	dec.UseNumber()
	if err := dec.Decode(&in); err != nil {
		respond(w, http.StatusBadRequest)
		return
	}
	reserve, ok := numNonNeg(in.Reserve)
	if !ok {
		respond(w, http.StatusBadRequest)
		return
	}
	cameras, ok := buildCameras(in.Cameras)
	if !ok {
		respond(w, http.StatusBadRequest)
		return
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if s.store.damaged {
		respond(w, http.StatusServiceUnavailable)
		return
	}
	if err := s.store.writeLocked(encodePolicy(reserve, cameras)); err != nil {
		respond(w, http.StatusInsufficientStorage)
		return
	}
	s.store.hasPolicy = true
	s.store.policy = &persistedPolicy{Reserve: reserve, Cameras: cameras}
	respond(w, http.StatusOK)
}

func (s *server) putHold(w http.ResponseWriter, r *http.Request) {
	var in holdIn
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		respond(w, http.StatusBadRequest)
		return
	}
	if !idRe.MatchString(in.ID) {
		respond(w, http.StatusBadRequest)
		return
	}
	if len(in.Camera) < 1 {
		respond(w, http.StatusBadRequest)
		return
	}
	from, ok := numNonNeg(in.From)
	if !ok {
		respond(w, http.StatusBadRequest)
		return
	}
	to, ok := numNonNeg(in.To)
	if !ok || from >= to {
		respond(w, http.StatusBadRequest)
		return
	}
	h := hold{ID: in.ID, Camera: in.Camera, From: from, To: to}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if s.store.damaged {
		respond(w, http.StatusServiceUnavailable)
		return
	}
	if ex, ok := s.store.holds[in.ID]; ok {
		if ex.Camera == h.Camera && ex.From == h.From && ex.To == h.To {
			respond(w, http.StatusOK) // idempotent, already durable
			return
		}
		respond(w, http.StatusConflict)
		return
	}
	if err := s.store.writeLocked(encodeHold(h)); err != nil {
		respond(w, http.StatusInsufficientStorage)
		return
	}
	s.store.holds[in.ID] = &h
	respond(w, http.StatusOK)
}

func (s *server) deleteHold(w http.ResponseWriter, r *http.Request, id string) {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if _, ok := s.store.holds[id]; !ok {
		respond(w, http.StatusNotFound)
		return
	}
	if s.store.damaged {
		respond(w, http.StatusServiceUnavailable)
		return
	}
	if err := s.store.writeLocked(encodeHoldDel(id)); err != nil {
		respond(w, http.StatusInsufficientStorage)
		return
	}
	delete(s.store.holds, id)
	respond(w, http.StatusOK)
}

func (s *server) getHolds(w http.ResponseWriter, r *http.Request) {
	s.store.mu.Lock()
	holds := make([]hold, 0, len(s.store.holds))
	for _, h := range s.store.holds {
		holds = append(holds, *h)
	}
	s.store.mu.Unlock()
	sort.Slice(holds, func(i, j int) bool { return holds[i].ID < holds[j].ID })
	respondJSON(w, holdResp{Holds: holds})
}

func (s *server) getStatus(w http.ResponseWriter, r *http.Request) {
	s.store.mu.Lock()
	damaged := s.store.damaged
	hasPolicy := s.store.hasPolicy
	var reserve int64
	if hasPolicy && !damaged {
		reserve = s.store.policy.Reserve
	}
	s.store.mu.Unlock()

	s.mu.Lock()
	snap := s.snap
	hasSnap := s.hasSnap
	s.mu.Unlock()

	state := statusOK
	if !hasPolicy || damaged {
		state = statusStop
	} else if hasSnap && snap.free < reserve {
		state = statusShort
	}

	resp := statusResp{State: state}
	if hasSnap {
		resp.Free = snap.free
		resp.Segments = snap.segments
		resp.Bytes = snap.bytes
		resp.Held = snap.held
	}
	respondJSON(w, resp)
}

func numNonNeg(n json.Number) (int64, bool) {
	v, err := n.Int64()
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func encodePolicy(reserve int64, cameras map[string]camRule) []byte {
	buf := make([]byte, 0, 10)
	buf = append(buf, opPolicy)
	var u [8]byte
	binary.BigEndian.PutUint64(u[:], uint64(reserve))
	buf = append(buf, u[:]...)
	buf = append(buf, byte(len(cameras)))
	for name, r := range cameras {
		var b [17]byte
		b[0] = byte(len(name))
		binary.BigEndian.PutUint64(b[1:9], uint64(r.Min))
		binary.BigEndian.PutUint64(b[9:17], uint64(r.Max))
		buf = append(buf, b[:17]...)
		buf = append(buf, []byte(name)...)
	}
	return buf
}

func encodeHold(h hold) []byte {
	buf := make([]byte, 0, 2+len(h.ID)+1+len(h.Camera)+16)
	buf = append(buf, opHoldPut)
	buf = append(buf, byte(len(h.ID)))
	buf = append(buf, []byte(h.ID)...)
	buf = append(buf, byte(len(h.Camera)))
	buf = append(buf, []byte(h.Camera)...)
	var u [8]byte
	binary.BigEndian.PutUint64(u[:], uint64(h.From))
	buf = append(buf, u[:]...)
	binary.BigEndian.PutUint64(u[:], uint64(h.To))
	buf = append(buf, u[:]...)
	return buf
}

func encodeHoldDel(id string) []byte {
	buf := make([]byte, 0, 2+len(id))
	buf = append(buf, opHoldDel)
	buf = append(buf, byte(len(id)))
	buf = append(buf, []byte(id)...)
	return buf
}

func respond(w http.ResponseWriter, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if code >= 200 && code < 300 {
		io.WriteString(w, "{}")
	}
}

func respondJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	json.NewEncoder(w).Encode(v)
}
