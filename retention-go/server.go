package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"
)

type Rule struct {
	Min int64 // seconds
	Max int64 // seconds
}

type Policy struct {
	Reserve int64 // bytes
	Cameras map[string]Rule
}

type Hold struct {
	ID     string `json:"id"`
	Camera string `json:"camera"`
	From   int64  `json:"from"`
	To     int64  `json:"to"`
}

// clampSec keeps min/max seconds small enough that *1000 never overflows;
// such values already mean "never" for any plausible clock.
const clampSec = 1 << 40

func clampSeconds(v int64) int64 {
	if v > clampSec {
		return clampSec
	}
	return v
}

type Server struct {
	mu        sync.Mutex // guards policy, holds, damaged
	videoDir  string
	stateDir  string
	clockFile string

	policyPath string
	holdsPath  string

	policy  *Policy // nil until a policy is set
	holds   map[string]Hold
	damaged bool

	statusCache *statusResp
	statusAt    time.Time

	freeFn func(string) (int64, bool) // diskFree; replaced in tests
}

func NewServer(videoDir, stateDir, clockFile string) *Server {
	s := &Server{
		videoDir:   videoDir,
		stateDir:   stateDir,
		clockFile:  clockFile,
		policyPath: filepath.Join(stateDir, "policy.json"),
		holdsPath:  filepath.Join(stateDir, "holds.json"),
		holds:      map[string]Hold{},
		freeFn:     diskFree,
	}
	s.load()
	return s
}

// On-disk formats.
type camFile struct {
	Min int64 `json:"min"`
	Max int64 `json:"max"`
}

type policyFile struct {
	Reserve int64             `json:"reserve"`
	Cameras map[string]camFile `json:"cameras"`
}

func (s *Server) load() {
	if b, err := readFileOrNil(s.policyPath); err != nil {
		s.damaged = true
	} else if b != nil {
		p, err := decodeState(b)
		if err != nil {
			s.damaged = true
		} else if pol, err := policyFromJSON(p); err != nil {
			s.damaged = true
		} else {
			s.policy = pol
		}
	}
	if b, err := readFileOrNil(s.holdsPath); err != nil {
		s.damaged = true
	} else if b != nil {
		p, err := decodeState(b)
		if err != nil {
			s.damaged = true
		} else if hs, err := holdsFromJSON(p); err != nil {
			s.damaged = true
		} else {
			for _, h := range hs {
				s.holds[h.ID] = h
			}
		}
	}
}

func (s *Server) savePolicy(p *Policy) (bool, error) {
	pf := policyFile{Reserve: p.Reserve, Cameras: make(map[string]camFile, len(p.Cameras))}
	for k, v := range p.Cameras {
		pf.Cameras[k] = camFile{Min: v.Min, Max: v.Max}
	}
	b, err := marshalJSON(pf)
	if err != nil {
		return false, err
	}
	return writeState(s.policyPath, b)
}

func (s *Server) saveHolds(holds map[string]Hold) (bool, error) {
	list := make([]Hold, 0, len(holds))
	for _, h := range holds {
		list = append(list, h)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	b, err := marshalJSON(list)
	if err != nil {
		return false, err
	}
	return writeState(s.holdsPath, b)
}

// ---- validation ----

var cameraNameRe = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
var holdIDRe = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

// jsonInt accepts only a JSON integer (not a string, float or exponent).
type jsonInt struct{ v int64 }

func (j *jsonInt) UnmarshalJSON(b []byte) error {
	n, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil {
		return errors.New("not an integer")
	}
	j.v = n
	return nil
}

type camJSON struct {
	Min *jsonInt `json:"min"`
	Max *jsonInt `json:"max"`
}

type policyJSON struct {
	Reserve *jsonInt            `json:"reserve"`
	Cameras map[string]*camJSON `json:"cameras"`
}

func intOf(n *jsonInt) (int64, error) {
	if n == nil {
		return 0, errors.New("missing number")
	}
	return n.v, nil
}

func policyFromParsed(pj *policyJSON) (*Policy, error) {
	reserve, err := intOf(pj.Reserve)
	if err != nil || reserve < 0 {
		return nil, errors.New("bad reserve")
	}
	if len(pj.Cameras) == 0 {
		return nil, errors.New("missing cameras")
	}
	cams := make(map[string]Rule, len(pj.Cameras))
	star := false
	for k, cv := range pj.Cameras {
		if k == "*" {
			star = true
		} else if !cameraNameRe.MatchString(k) {
			return nil, errors.New("bad camera name")
		}
		if cv == nil {
			return nil, errors.New("bad camera rule")
		}
		mn, err1 := intOf(cv.Min)
		mx, err2 := intOf(cv.Max)
		if err1 != nil || err2 != nil || mn < 0 || mx < 0 || mn > mx {
			return nil, errors.New("bad camera rule")
		}
		cams[k] = Rule{Min: clampSeconds(mn), Max: clampSeconds(mx)}
	}
	if !star {
		return nil, errors.New(`missing "*" camera`)
	}
	return &Policy{Reserve: reserve, Cameras: cams}, nil
}

func policyFromJSON(payload []byte) (*Policy, error) {
	var pj policyJSON
	if err := json.Unmarshal(payload, &pj); err != nil {
		return nil, err
	}
	return policyFromParsed(&pj)
}

func holdsFromJSON(payload []byte) ([]Hold, error) {
	var hs []Hold
	if err := json.Unmarshal(payload, &hs); err != nil {
		return nil, err
	}
	for _, h := range hs {
		if !validHold(h) {
			return nil, errors.New("bad hold")
		}
	}
	return hs, nil
}

func validHold(h Hold) bool {
	return holdIDRe.MatchString(h.ID) && cameraNameRe.MatchString(h.Camera) &&
		h.From >= 0 && h.To >= 0 && h.From < h.To
}

type holdJSON struct {
	ID     *string  `json:"id"`
	Camera *string  `json:"camera"`
	From   *jsonInt `json:"from"`
	To     *jsonInt `json:"to"`
}

func holdFromParsed(hj *holdJSON) (Hold, error) {
	if hj.ID == nil || hj.Camera == nil {
		return Hold{}, errors.New("missing field")
	}
	h := Hold{ID: *hj.ID, Camera: *hj.Camera}
	var err error
	if h.From, err = intOf(hj.From); err != nil {
		return Hold{}, err
	}
	if h.To, err = intOf(hj.To); err != nil {
		return Hold{}, err
	}
	if !validHold(h) {
		return Hold{}, errors.New("bad hold")
	}
	return h, nil
}

// decodeJSON strictly decodes exactly one JSON value from the body.
func decodeJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(r.Body)
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err == nil {
		return errors.New("trailing data")
	} else if !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

// ---- HTTP ----

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/policy", s.handlePolicy)
	mux.HandleFunc("/hold", s.handleHold)
	mux.HandleFunc("/hold/{id}", s.handleHoldID)
	mux.HandleFunc("/holds", s.handleHolds)
	mux.HandleFunc("/status", s.handleStatus)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	})
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func methodNotAllowed(w http.ResponseWriter) {
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
}

func badRequest(w http.ResponseWriter) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": "malformed request"})
}

func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		methodNotAllowed(w)
		return
	}
	var pj policyJSON
	if err := decodeJSON(r, &pj); err != nil {
		badRequest(w)
		return
	}
	pol, err := policyFromParsed(&pj)
	if err != nil {
		badRequest(w)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.damaged {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "state damaged"})
		return
	}
	replaced, err := s.savePolicy(pol)
	if replaced {
		// The file holds pol even if the final sync failed; keep memory and
		// file equal so a later write cannot drop a durably stored policy.
		s.policy = pol
	}
	if err != nil {
		writeJSON(w, http.StatusInsufficientStorage, map[string]string{"error": "cannot store"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

func (s *Server) handleHold(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		methodNotAllowed(w)
		return
	}
	var hj holdJSON
	if err := decodeJSON(r, &hj); err != nil {
		badRequest(w)
		return
	}
	h, err := holdFromParsed(&hj)
	if err != nil {
		badRequest(w)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.damaged {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "state damaged"})
		return
	}
	if old, ok := s.holds[h.ID]; ok {
		if old == h {
			writeJSON(w, http.StatusOK, map[string]any{})
		} else {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "hold exists"})
		}
		return
	}
	next := make(map[string]Hold, len(s.holds)+1)
	for k, v := range s.holds {
		next[k] = v
	}
	next[h.ID] = h
	replaced, err := s.saveHolds(next)
	if replaced {
		// The file holds next even if the final sync failed; keep memory and
		// file equal so a later write cannot drop a durably stored hold.
		s.holds = next
	}
	if err != nil {
		writeJSON(w, http.StatusInsufficientStorage, map[string]string{"error": "cannot store"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

func (s *Server) handleHoldID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		methodNotAllowed(w)
		return
	}
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.damaged {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "state damaged"})
		return
	}
	if _, ok := s.holds[id]; !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such hold"})
		return
	}
	next := make(map[string]Hold, len(s.holds))
	for k, v := range s.holds {
		if k != id {
			next[k] = v
		}
	}
	replaced, err := s.saveHolds(next)
	if replaced {
		s.holds = next
	}
	if err != nil {
		writeJSON(w, http.StatusInsufficientStorage, map[string]string{"error": "cannot store"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

func (s *Server) handleHolds(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w)
		return
	}
	s.mu.Lock()
	list := make([]Hold, 0, len(s.holds))
	for _, h := range s.holds {
		list = append(list, h)
	}
	s.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	writeJSON(w, http.StatusOK, map[string]any{"holds": list})
}

type statusResp struct {
	State    string `json:"state"`
	Free     int64  `json:"free"`
	Segments int64  `json:"segments"`
	Bytes    int64  `json:"bytes"`
	Held     int64  `json:"held"`
}

const statusTTL = 3 * time.Second

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w)
		return
	}
	s.mu.Lock()
	if s.statusCache != nil && time.Since(s.statusAt) < statusTTL {
		resp := *s.statusCache
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, resp)
		return
	}
	damaged, pol := s.damaged, s.policy
	holds := holdsByCamera(s.holds)
	s.mu.Unlock()

	free, _ := s.freeFn(s.videoDir)
	segs, bytes, held := scanStatus(s.videoDir, holds)

	state := "ok"
	if damaged || pol == nil {
		state = "stopped"
	} else if free < pol.Reserve {
		state = "short"
	}
	resp := statusResp{State: state, Free: free, Segments: segs, Bytes: bytes, Held: held}

	s.mu.Lock()
	s.statusCache = &resp
	s.statusAt = time.Now()
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

func holdsByCamera(holds map[string]Hold) map[string][]Hold {
	byCam := map[string][]Hold{}
	for _, h := range holds {
		byCam[h.Camera] = append(byCam[h.Camera], h)
	}
	return byCam
}
