package app

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// record is one durable mutation appended to the log. Type is "acquire",
// "renew" or "release".
type record struct {
	Type     string `json:"t"`
	Camera   string `json:"c"`
	Holder   string `json:"h,omitempty"`
	Token    int64  `json:"k,omitempty"`
	Deadline int64  `json:"d,omitempty"` // unix nano of the current lease's end
}

// camState is the live view of a single camera.
type camState struct {
	holder   string        // current lease holder ("" when free)
	token    int64         // current lease token (0 when free)
	deadline time.Time     // current lease end (zero when free)
	maxToken int64         // highest token ever issued; rises, never falls
}

// Store holds all camera state and persists every acknowledged change to a
// write-ahead log so that nothing answered 200 can be lost across a kill -9.
type Store struct {
	dir  string
	path string
	file *os.File

	mu   sync.Mutex // guards file + cams so a 200 always follows its own fsync
	cams map[string]*camState
	now  func() time.Time
}

// NewStore opens (creating if needed) the log in dir and replays it.
func NewStore(dir string) (*Store, error) {
	s := &Store{
		dir:  dir,
		path: filepath.Join(dir, "lease.log"),
		cams: make(map[string]*camState),
		now:  time.Now,
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(s.path, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	s.file = f
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

// load replays the whole log into memory and then drops any torn tail so that
// future appends start at the end of the last good record.
func (s *Store) load() error {
	if _, err := s.file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	br := bufio.NewReader(s.file)
	good := int64(0)
	for {
		var lb [4]byte
		if _, err := io.ReadFull(br, lb[:]); err != nil {
			break // EOF or a torn length prefix
		}
		length := binary.BigEndian.Uint32(lb[:])
		if length == 0 || length > 1<<20 {
			break // impossible size -> corruption
		}
		body := make([]byte, length)
		if _, err := io.ReadFull(br, body); err != nil {
			break
		}
		var cb [4]byte
		if _, err := io.ReadFull(br, cb[:]); err != nil {
			break
		}
		if crc32.ChecksumIEEE(body) != binary.BigEndian.Uint32(cb[:]) {
			break
		}
		var rec record
		if err := json.Unmarshal(body, &rec); err != nil {
			break
		}
		s.apply(&rec)
		good += int64(len(lb) + len(body) + len(cb))
	}
	return s.file.Truncate(good)
}

func (s *Store) apply(r *record) {
	c := s.cams[r.Camera]
	if c == nil {
		c = &camState{}
		s.cams[r.Camera] = c
	}
	switch r.Type {
	case "acquire":
		c.holder = r.Holder
		c.token = r.Token
		c.deadline = time.Unix(0, r.Deadline)
		c.maxToken = r.Token
	case "renew":
		c.deadline = time.Unix(0, r.Deadline)
	case "release":
		c.holder = ""
		c.token = 0
		c.deadline = time.Time{}
	}
}

// append writes one record and fsyncs it. Callers hold s.mu.
func (s *Store) append(rec *record) error {
	body, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(body)))
	buf.Write(lb[:])
	buf.Write(body)
	var cb [4]byte
	binary.BigEndian.PutUint32(cb[:], crc32.ChecksumIEEE(body))
	buf.Write(cb[:])
	if _, err := s.file.Write(buf.Bytes()); err != nil {
		return err
	}
	return s.file.Sync()
}

// acquire grants the camera when nothing holds an unexpired lease. On grant it
// returns the new token and appends the record; on rejection it returns the
// current holder for the 409 body.
func (s *Store) acquire(camera, holder string, ttlMs int64) (token int64, cur string, ok bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.cams[camera]
	now := s.now()
	if c != nil && now.Before(c.deadline) {
		return 0, c.holder, false, nil
	}
	var maxTok int64
	if c != nil {
		maxTok = c.maxToken
	}
	token = maxTok + 1 // 0+1 = 1 for an unknown camera
	deadline := now.Add(time.Duration(ttlMs) * time.Millisecond)
	if err = s.append(&record{
		Type:     "acquire",
		Camera:   camera,
		Holder:   holder,
		Token:    token,
		Deadline: deadline.UnixNano(),
	}); err != nil {
		return 0, "", false, err
	}
	if c == nil {
		c = &camState{}
		s.cams[camera] = c
	}
	c.holder, c.token, c.deadline, c.maxToken = holder, token, deadline, token
	return token, holder, true, nil
}

// renew extends only the current, matching, unexpired lease.
func (s *Store) renew(camera, holder string, token int64, ttlMs int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.cams[camera]
	now := s.now()
	if c == nil || c.holder != holder || c.token != token || !now.Before(c.deadline) {
		return false
	}
	deadline := now.Add(time.Duration(ttlMs) * time.Millisecond)
	if err := s.append(&record{
		Type:     "renew",
		Camera:   camera,
		Token:    token,
		Deadline: deadline.UnixNano(),
	}); err != nil {
		return false
	}
	c.deadline = deadline
	return true
}

// release clears only the current, matching, unexpired lease, keeping maxToken.
func (s *Store) release(camera, holder string, token int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.cams[camera]
	now := s.now()
	if c == nil || c.holder != holder || c.token != token || !now.Before(c.deadline) {
		return false
	}
	if err := s.append(&record{Type: "release", Camera: camera}); err != nil {
		return false
	}
	c.holder, c.token, c.deadline = "", 0, time.Time{}
	return true
}

// lease reports a camera only when it is held and unexpired.
func (s *Store) lease(camera string) (string, int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.cams[camera]
	if c == nil || !s.now().Before(c.deadline) {
		return "", 0, false
	}
	return c.holder, c.token, true
}

// write succeeds only when token is the newest token ever issued for the camera.
func (s *Store) write(camera string, token int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.cams[camera]
	return c != nil && c.maxToken == token
}
