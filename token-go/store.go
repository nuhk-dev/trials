package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lestrrat-go/jwx/v2/jwk"
)

// Timing policy knobs (variables so tests can shorten them).
var (
	refreshInterval = 5 * time.Second
	retryInterval   = 1 * time.Second
	fetchTimeout    = 2 * time.Second
	stalenessLimit  = 20 * time.Second
	kidMissWindow   = 1 * time.Second
	maxJWKSSet      = 256 * 1024
)

const (
	keyFound = iota
	keyUnusable
	keyUnknown
)

// storedKey is one parsed JWK plus the raw JSON object it came from. Key
// rules are checked against the raw fields so that non-string values
// (a numeric "use", say) are caught exactly.
type storedKey struct {
	k   jwk.Key
	raw map[string]any
	kid string
	alg string // stated "alg", "" when the key states none
}

type store struct {
	url     string
	client  *http.Client
	fetchMu sync.Mutex

	mu       sync.RWMutex
	keys     []storedKey
	lastGood time.Time

	kidMu        sync.Mutex
	lastKidFetch time.Time
}

func newStore(url string) *store {
	return &store{
		url: url,
		client: &http.Client{
			Timeout: fetchTimeout,
			// Redirects are never followed.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// start kicks off the initial fetch, then refetches every refreshInterval;
// after any failure it retries every retryInterval.
func (s *store) start(ctx context.Context) {
	go func() {
		for {
			interval := retryInterval
			if s.fetch() {
				interval = refreshInterval
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(interval):
			}
		}
	}()
}

// fetch gets a fresh key set; on any failure the last good set is kept.
func (s *store) fetch() bool {
	if s.url == "" {
		return false
	}
	s.fetchMu.Lock()
	defer s.fetchMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return false
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxJWKSSet)+1))
	if err != nil || len(data) > maxJWKSSet {
		return false
	}
	keys, ok := parseJWKSet(data)
	if !ok {
		return false
	}
	s.mu.Lock()
	s.keys = keys
	s.lastGood = time.Now()
	s.mu.Unlock()
	return true
}

// parseJWKSet parses a JSON Web Key Set: the whole body must be one valid
// UTF-8 (RFC 8259 §8.1) JSON object with no repeated names and a "keys"
// array. Go's decoder silently maps invalid UTF-8 bytes to U+FFFD, so the
// raw bytes are checked first: a body that is not valid UTF-8 is not a
// valid key set at all and the last good set must be kept. Within an
// otherwise valid document, each entry is screened on its own; an entry
// that is not an object, breaks the basic key rules, or cannot be parsed
// is skipped — it never stops the others from being used. Duplicate kids
// are kept (the kid becomes unusable).
func parseJWKSet(data []byte) ([]storedKey, bool) {
	if !utf8.Valid(data) {
		return nil, false
	}
	v, err := parseJSONStrict(data)
	if err != nil {
		return nil, false
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	raw, ok := obj["keys"].([]any)
	if !ok {
		return nil, false
	}
	keys := make([]storedKey, 0, len(raw))
	for _, item := range raw {
		kobj, ok := item.(map[string]any)
		if !ok {
			continue // not a JSON object
		}
		if !screenJWK(kobj) {
			continue
		}
		kb, err := json.Marshal(kobj)
		if err != nil {
			continue
		}
		k, err := jwk.ParseKey(kb)
		if err != nil {
			continue
		}
		kid, _ := kobj["kid"].(string)
		alg, _ := kobj["alg"].(string)
		keys = append(keys, storedKey{k: k, raw: kobj, kid: kid, alg: alg})
	}
	return keys, true
}

// screenJWK rejects entries the key rules never allow as usable: a missing
// kty, non-string common fields, a stated use that is not "sig". Skipping
// such an entry is the same as refusing every token under its kid.
func screenJWK(obj map[string]any) bool {
	kt, ok := obj["kty"].(string)
	if !ok || (kt != "RSA" && kt != "EC" && kt != "OKP" && kt != "oct") {
		return false
	}
	for _, name := range []string{"kid", "alg", "crv"} {
		if v, has := obj[name]; has {
			if _, ok := v.(string); !ok {
				return false
			}
		}
	}
	if v, has := obj["use"]; has {
		if u, ok := v.(string); !ok || u != "sig" {
			return false
		}
	}
	return true
}

// stale reports whether there has been no good fetch within stalenessLimit
// (or ever).
func (s *store) stale() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.keys == nil || time.Since(s.lastGood) > stalenessLimit
}

// lookup finds the usable key for kid under alg. A kid with two keys is
// unusable; a key that breaks the key rules is unusable.
func (s *store) lookup(kid, alg string) (any, int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.keys == nil {
		return nil, keyUnknown
	}
	n := 0
	var pub any
	for i := range s.keys {
		sk := s.keys[i]
		if sk.kid != kid {
			continue
		}
		n++
		if p, ok := usableKeyFor(sk, alg); ok {
			pub = p
		}
	}
	switch {
	case n == 0:
		return nil, keyUnknown
	case n >= 2:
		return nil, keyUnusable
	case pub == nil:
		return nil, keyUnusable
	}
	return pub, keyFound
}

// usableKeyFor checks a key against the rules for alg: the key must be of
// the kind alg needs (RSA of at least 2048 bits; EC on P-256; OKP Ed25519),
// and a stated alg must be the same. use was already screened to "sig".
func usableKeyFor(sk storedKey, alg string) (any, bool) {
	if sk.kid == "" {
		return nil, false
	}
	if sk.alg != "" && sk.alg != alg {
		return nil, false
	}
	kt, _ := sk.raw["kty"].(string)
	switch alg {
	case "RS256":
		if kt != "RSA" {
			return nil, false
		}
		var pk rsa.PublicKey
		if err := sk.k.Raw(&pk); err != nil {
			return nil, false
		}
		if pk.Size()*8 < 2048 {
			return nil, false
		}
		return &pk, true
	case "ES256":
		if kt != "EC" {
			return nil, false
		}
		if crv, _ := sk.raw["crv"].(string); crv != "P-256" {
			return nil, false
		}
		var pk ecdsa.PublicKey
		if err := sk.k.Raw(&pk); err != nil {
			return nil, false
		}
		if pk.Curve != elliptic.P256() {
			return nil, false
		}
		if pk.X == nil || pk.Y == nil || !pk.Curve.IsOnCurve(pk.X, pk.Y) {
			return nil, false
		}
		return &pk, true
	case "EdDSA":
		if kt != "OKP" {
			return nil, false
		}
		if crv, _ := sk.raw["crv"].(string); crv != "Ed25519" {
			return nil, false
		}
		var pk ed25519.PublicKey
		if err := sk.k.Raw(&pk); err != nil || len(pk) != ed25519.PublicKeySize {
			return nil, false
		}
		return pk, true
	}
	return nil, false
}

// refreshForKid fetches for an unknown kid, at most once per second between
// all of them.
func (s *store) refreshForKid() {
	s.kidMu.Lock()
	if !s.lastKidFetch.IsZero() && time.Since(s.lastKidFetch) < kidMissWindow {
		s.kidMu.Unlock()
		return
	}
	s.lastKidFetch = time.Now()
	s.kidMu.Unlock()
	s.fetch()
}
