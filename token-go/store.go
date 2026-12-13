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

type store struct {
	url     string
	client  *http.Client
	fetchMu sync.Mutex

	mu       sync.RWMutex
	set      jwk.Set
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
	set, ok := parseJWKSet(data)
	if !ok {
		return false
	}
	s.mu.Lock()
	s.set = set
	s.lastGood = time.Now()
	s.mu.Unlock()
	return true
}

// parseJWKSet strictly parses a JSON Web Key Set: one JSON object with no
// repeated names and a "keys" array. A key that cannot be parsed is skipped;
// it does not stop the others being used.
func parseJWKSet(data []byte) (jwk.Set, bool) {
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
	set := jwk.NewSet()
	for _, item := range raw {
		kobj, ok := item.(map[string]any)
		if !ok {
			return nil, false
		}
		kb, err := json.Marshal(kobj)
		if err != nil {
			return nil, false
		}
		k, err := jwk.ParseKey(kb)
		if err != nil {
			continue
		}
		if err := set.AddKey(k); err != nil {
			return nil, false
		}
	}
	return set, true
}

// stale reports whether there has been no good fetch within stalenessLimit
// (or ever).
func (s *store) stale() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.set == nil || time.Since(s.lastGood) > stalenessLimit
}

// lookup finds the usable key for kid under alg. A kid with two keys is
// unusable; a key that breaks the key rules is unusable.
func (s *store) lookup(kid, alg string) (any, int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.set == nil {
		return nil, keyUnknown
	}
	n := 0
	var pub any
	for i := 0; i < s.set.Len(); i++ {
		k, ok := s.set.Key(i)
		if !ok || k.KeyID() != kid {
			continue
		}
		n++
		if p, ok := usableKeyFor(k, alg); ok {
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
// the kind alg needs, state use "sig" if it states one, and state alg itself
// only if it is the same.
func usableKeyFor(k jwk.Key, alg string) (any, bool) {
	if k.KeyID() == "" {
		return nil, false
	}
	if a := k.Algorithm(); a != nil && a.String() != "" && a.String() != alg {
		return nil, false
	}
	if u := k.KeyUsage(); u != "" && u != "sig" {
		return nil, false
	}
	kt := k.KeyType().String()
	switch alg {
	case "RS256":
		if kt != "RSA" {
			return nil, false
		}
		var pk *rsa.PublicKey
		if err := k.Raw(&pk); err != nil || pk == nil {
			return nil, false
		}
		if pk.Size()*8 < 2048 {
			return nil, false
		}
		return pk, true
	case "ES256":
		if kt != "EC" {
			return nil, false
		}
		var pk *ecdsa.PublicKey
		if err := k.Raw(&pk); err != nil || pk == nil {
			return nil, false
		}
		if pk.Curve != elliptic.P256() {
			return nil, false
		}
		return pk, true
	case "EdDSA":
		if kt != "OKP" {
			return nil, false
		}
		var pk ed25519.PublicKey
		if err := k.Raw(&pk); err != nil || pk == nil {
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
