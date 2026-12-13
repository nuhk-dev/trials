package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"syscall"

	"github.com/cockroachdb/pebble"
	"github.com/cockroachdb/pebble/vfs"
)

var (
	ErrConflict = errors.New("key conflict")
	ErrNotFound = errors.New("not found")
	ErrFull     = errors.New("disk full")
	ErrFuture   = errors.New("n above feed")
)

var (
	one        = []byte("1")
	metaLast   = []byte("zlast")
	changeUpp  = []byte("d") // exclusive upper bound for the "c..." range
)

// record is what a stored change looks like on disk (n comes from the key).
type record struct {
	ID   string  `json:"id"`
	Op   string  `json:"op"`
	Data *string `json:"data,omitempty"`
}

// keyRecord remembers, for a client key, which op it was used for, the n it
// got, and a hash of the request so retries are idempotent forever.
type keyRecord struct {
	Op string `json:"op"`
	N  uint64 `json:"n"`
	H  string `json:"h"`
}

func cKey(n uint64) []byte {
	b := make([]byte, 9)
	b[0] = 'c'
	binary.BigEndian.PutUint64(b[1:], n)
	return b
}

func kKey(key string) []byte {
	b := make([]byte, 0, 1+len(key))
	b = append(b, 'k')
	return append(b, key...)
}

func iKey(id string) []byte {
	b := make([]byte, 0, 1+len(id))
	b = append(b, 'i')
	return append(b, id...)
}

func be64(n uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, n)
	return b
}

func reqHash(op, id, data string) string {
	h := sha256.New()
	h.Write([]byte(op))
	h.Write([]byte{0})
	h.Write([]byte(id))
	h.Write([]byte{0})
	h.Write([]byte(data))
	return hex.EncodeToString(h.Sum(nil))
}

// mapCommitErr translates a commit failure into a service error.
func mapCommitErr(err error) error {
	if errors.Is(err, syscall.ENOSPC) || strings.Contains(err.Error(), "no space left on device") {
		return ErrFull
	}
	return err
}

type Store struct {
	db *pebble.DB

	// mu serializes mutations so number assignment, key checks and the
	// write are one atomic step (no gaps, no duplicate keys).
	mu sync.Mutex

	// notification: subscribers get the current channel; every committed
	// change closes it, waking all waiters.
	nmu sync.Mutex
	nch chan struct{}
}

func NewStore(dir string, fs vfs.FS) (*Store, error) {
	if fs == nil {
		fs = vfs.Default
	}
	opts := &pebble.Options{}
	opts.FS = fs
	opts.CacheSize = 16 << 20 // bounded block cache keeps RSS small
	opts.MemTableSize = 4 << 20
	db, err := pebble.Open(dir, opts)
	if err != nil {
		return nil, err
	}
	return &Store{db: db, nch: make(chan struct{})}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) subscribe() <-chan struct{} {
	s.nmu.Lock()
	defer s.nmu.Unlock()
	return s.nch
}

func (s *Store) broadcast() {
	s.nmu.Lock()
	close(s.nch)
	s.nch = make(chan struct{})
	s.nmu.Unlock()
}

// get returns the raw value for key. pebble.Get gives (nil, nil, nil) for a
// missing key.
func (s *Store) get(key []byte) ([]byte, error) {
	v, closer, err := s.db.Get(key)
	if err != nil {
		return nil, err
	}
	if v == nil {
		return nil, nil
	}
	out := make([]byte, len(v))
	copy(out, v)
	closer.Close()
	return out, nil
}

func (s *Store) Last() (uint64, error) {
	v, err := s.get(metaLast)
	if err != nil {
		return 0, err
	}
	if len(v) < 8 {
		return 0, nil
	}
	return binary.BigEndian.Uint64(v), nil
}

func (s *Store) getKeyRec(key string) (keyRecord, bool, error) {
	v, err := s.get(kKey(key))
	if err != nil {
		return keyRecord{}, false, err
	}
	if v == nil {
		return keyRecord{}, false, nil
	}
	var rec keyRecord
	if err := json.Unmarshal(v, &rec); err != nil {
		return keyRecord{}, false, err
	}
	return rec, true, nil
}

// Put appends a put change, or returns the existing n for a duplicate key.
func (s *Store) Put(id, data, key string) (uint64, error) {
	h := reqHash("put", id, data)
	s.mu.Lock()
	defer s.mu.Unlock()

	if rec, ok, err := s.getKeyRec(key); err != nil {
		return 0, err
	} else if ok {
		if rec.Op == "put" && rec.H == h {
			return rec.N, nil
		}
		return 0, ErrConflict
	}

	last, err := s.Last()
	if err != nil {
		return 0, err
	}
	n := last + 1

	rb, err := json.Marshal(record{ID: id, Op: "put", Data: &data})
	if err != nil {
		return 0, err
	}
	kb, err := json.Marshal(keyRecord{Op: "put", N: n, H: h})
	if err != nil {
		return 0, err
	}

	b := s.db.NewBatch()
	defer b.Close()
	b.Set(cKey(n), rb, nil)
	b.Set(kKey(key), kb, nil)
	b.Set(iKey(id), one, nil)
	b.Set(metaLast, be64(n), nil)
	if err := s.db.Apply(b, pebble.Sync); err != nil {
		return 0, mapCommitErr(err)
	}
	s.broadcast()
	return n, nil
}

// Remove appends a remove change, or returns the existing n for a duplicate
// key. A missing id is ErrNotFound (the key is not used up).
func (s *Store) Remove(id, key string) (uint64, error) {
	h := reqHash("remove", id, "")
	s.mu.Lock()
	defer s.mu.Unlock()

	if rec, ok, err := s.getKeyRec(key); err != nil {
		return 0, err
	} else if ok {
		if rec.Op == "remove" && rec.H == h {
			return rec.N, nil
		}
		return 0, ErrConflict
	}

	v, err := s.get(iKey(id))
	if err != nil {
		return 0, err
	}
	if v == nil {
		return 0, ErrNotFound
	}

	last, err := s.Last()
	if err != nil {
		return 0, err
	}
	n := last + 1

	rb, err := json.Marshal(record{ID: id, Op: "remove"})
	if err != nil {
		return 0, err
	}
	kb, err := json.Marshal(keyRecord{Op: "remove", N: n, H: h})
	if err != nil {
		return 0, err
	}

	b := s.db.NewBatch()
	defer b.Close()
	b.Set(cKey(n), rb, nil)
	b.Delete(iKey(id), nil)
	b.Set(kKey(key), kb, nil)
	b.Set(metaLast, be64(n), nil)
	if err := s.db.Apply(b, pebble.Sync); err != nil {
		return 0, mapCommitErr(err)
	}
	s.broadcast()
	return n, nil
}

// changeOut is the wire shape of one change.
type changeOut struct {
	N    uint64  `json:"n"`
	ID   string  `json:"id"`
	Op   string  `json:"op"`
	Data *string `json:"data,omitempty"`
}

// Since returns up to limit changes numbered above n, plus the feed's last
// number. If n is above last it returns ErrFuture.
func (s *Store) Since(n uint64, limit int) ([]changeOut, uint64, error) {
	last, err := s.Last()
	if err != nil {
		return nil, 0, err
	}
	if n > last {
		return nil, last, ErrFuture
	}
	lb := cKey(n + 1)
	it, err := s.db.NewIter(&pebble.IterOptions{LowerBound: lb, UpperBound: changeUpp})
	if err != nil {
		return nil, 0, err
	}
	defer it.Close()

	out := []changeOut{}
	for it.SeekGE(lb); it.Valid() && len(out) < limit; it.Next() {
		var rec record
		if err := json.Unmarshal(it.Value(), &rec); err != nil {
			continue
		}
		key := it.Key()
		if len(key) < 9 {
			continue
		}
		out = append(out, changeOut{
			N:    binary.BigEndian.Uint64(key[1:]),
			ID:   rec.ID,
			Op:   rec.Op,
			Data: rec.Data,
		})
	}
	return out, last, nil
}
