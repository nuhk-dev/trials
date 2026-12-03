package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	maxJWKSBytes = 256 * 1024
	fetchTimeout = 2 * time.Second
	refreshEvery = 5 * time.Second
	retryEvery   = 1 * time.Second
	minFetchGap  = 1 * time.Second
	staleAfter   = 20 * time.Second
	waitForFetch = 5 * time.Second
)

// jwk is a usable verification key. alg is the key's stated alg ("" if none).
type jwk struct {
	alg string
	pub any
}

// keySet maps kid -> key. A nil value means the kid is present in the set
// but unusable (duplicate kid, or a key that broke the rules).
type keySet struct {
	keys map[string]*jwk
	at   time.Time // when this set was fetched successfully (monotonic)
}

type store struct {
	url     string
	client  *http.Client
	cur     atomic.Pointer[keySet]
	mu      sync.Mutex
	waiters []chan struct{}
	kick    chan struct{}
}

func newStore(url string) *store {
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: fetchTimeout}).DialContext,
		ResponseHeaderTimeout: fetchTimeout,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
		DisableCompression:    true,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   fetchTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &store{url: url, client: client, kick: make(chan struct{}, 1)}
}

func (s *store) current() *keySet {
	return s.cur.Load()
}

func (s *store) hasWaiters() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.waiters) > 0
}

// waitFetch asks for a fetch that starts after this call and waits for it
// to finish (bounded by a timeout and the request context).
func (s *store) waitFetch(ctx context.Context) {
	ch := make(chan struct{})
	s.mu.Lock()
	s.waiters = append(s.waiters, ch)
	s.mu.Unlock()
	select {
	case s.kick <- struct{}{}:
	default:
	}
	t := time.NewTimer(waitForFetch)
	defer t.Stop()
	select {
	case <-ch:
	case <-ctx.Done():
	case <-t.C:
	}
}

// run is the only goroutine that fetches. Fetch starts are at least
// minFetchGap apart; on success the next is refreshEvery later, on failure
// retryEvery later; waiting checks pull it forward (rate limited).
func (s *store) run() {
	var lastStart time.Time
	next := time.Now()
	for {
		for {
			wake := next
			if s.hasWaiters() {
				if e := lastStart.Add(minFetchGap); e.Before(wake) {
					wake = e
				}
			}
			d := time.Until(wake)
			if d <= 0 {
				break
			}
			t := time.NewTimer(d)
			select {
			case <-t.C:
			case <-s.kick:
				t.Stop()
			}
		}
		lastStart = time.Now()
		s.mu.Lock()
		ws := s.waiters
		s.waiters = nil
		s.mu.Unlock()
		ok := s.fetchOnce()
		for _, w := range ws {
			close(w)
		}
		if ok {
			next = lastStart.Add(refreshEvery)
		} else {
			next = lastStart.Add(retryEvery)
		}
	}
}

func (s *store) fetchOnce() bool {
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil || len(body) > maxJWKSBytes {
		return false
	}
	keys, ok := parseJWKS(body)
	if !ok {
		return false
	}
	s.cur.Store(&keySet{keys: keys, at: time.Now()})
	return true
}

// parseJWKS accepts a JSON object with a "keys" array. Broken entries are
// skipped; a kid that appears more than once maps to nil (unusable).
//
// The document as a whole is a failure (keep the last good set) unless it is
// valid UTF-8 JSON, a top-level object with no repeated name, whose "keys"
// member is an array of JSON objects, and at least one entry is a usable key.
// Repeated names inside one key entry only make that key unusable.
func parseJWKS(body []byte) (map[string]*jwk, bool) {
	if !utf8.Valid(body) {
		return nil, false
	}
	arr, ok := topLevelKeys(body)
	if !ok || len(arr) == 0 {
		return nil, false
	}
	for _, r := range arr {
		t := bytes.TrimLeft(r, " \t\r\n")
		if len(t) == 0 || t[0] != '{' {
			return nil, false
		}
	}
	keys, usable := buildKeys(arr)
	if usable == 0 {
		return nil, false
	}
	return keys, true
}

// topLevelKeys reads a JSON object, refusing repeated top-level names and
// trailing data, and returns the raw entries of its "keys" array.
func topLevelKeys(body []byte) ([]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	t, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return nil, false
	}
	seen := make(map[string]bool)
	var keysRaw json.RawMessage
	haveKeys := false
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, false
		}
		k, ok := kt.(string)
		if !ok || seen[k] {
			return nil, false
		}
		seen[k] = true
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, false
		}
		if k == "keys" {
			keysRaw = raw
			haveKeys = true
		}
	}
	end, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if d, ok := end.(json.Delim); !ok || d != '}' {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	if !haveKeys {
		return nil, false
	}
	kt := bytes.TrimLeft(keysRaw, " \t\r\n")
	if len(kt) == 0 || kt[0] != '[' {
		return nil, false
	}
	var arr []json.RawMessage
	if json.Unmarshal(kt, &arr) != nil {
		return nil, false
	}
	return arr, true
}

// buildKeys returns the kid -> key map and how many entries parsed into a
// usable key (before duplicate kids are made unusable).
func buildKeys(arr []json.RawMessage) (map[string]*jwk, int) {
	counts := make(map[string]int)
	keys := make(map[string]*jwk)
	usable := 0
	for _, r := range arr {
		var loose map[string]json.RawMessage
		if json.Unmarshal(r, &loose) != nil || loose == nil {
			continue
		}
		kidRaw, ok := loose["kid"]
		if !ok {
			continue
		}
		var kid string
		if json.Unmarshal(kidRaw, &kid) != nil || kid == "" {
			continue
		}
		k := parseKey(r) // nil if broken
		if k != nil {
			usable++
		}
		counts[kid]++
		if counts[kid] > 1 {
			keys[kid] = nil
			continue
		}
		keys[kid] = k
	}
	return keys, usable
}

func keyBytes(v any) ([]byte, bool) {
	s, ok := v.(string)
	if !ok {
		return nil, false
	}
	s = strings.TrimRight(s, "=")
	if s == "" {
		return nil, false
	}
	for i := 0; i < len(s); i++ {
		if !isB64URLChar(s[i]) {
			return nil, false
		}
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil, false
	}
	return b, true
}

func parseKey(raw []byte) *jwk {
	v, err := parseStrict(raw)
	if err != nil {
		return nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	kty, ok := m["kty"].(string)
	if !ok {
		return nil
	}
	if u, has := m["use"]; has {
		if us, ok := u.(string); !ok || us != "sig" {
			return nil
		}
	}
	alg := ""
	if av, has := m["alg"]; has {
		as, ok := av.(string)
		if !ok {
			return nil
		}
		alg = as
	}
	switch kty {
	case "RSA":
		if alg != "" && alg != "RS256" {
			return nil
		}
		nb, ok := keyBytes(m["n"])
		if !ok {
			return nil
		}
		eb, ok := keyBytes(m["e"])
		if !ok {
			return nil
		}
		n := new(big.Int).SetBytes(nb)
		if n.BitLen() < 2048 || n.BitLen() > 16384 || n.Bit(0) == 0 {
			return nil
		}
		e := new(big.Int).SetBytes(eb)
		if !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 || e.Bit(0) == 0 {
			return nil
		}
		return &jwk{alg: alg, pub: &rsa.PublicKey{N: n, E: int(e.Int64())}}
	case "EC":
		if alg != "" && alg != "ES256" {
			return nil
		}
		if crv, ok := m["crv"].(string); !ok || crv != "P-256" {
			return nil
		}
		x, ok := keyBytes(m["x"])
		if !ok || len(x) != 32 {
			return nil
		}
		y, ok := keyBytes(m["y"])
		if !ok || len(y) != 32 {
			return nil
		}
		pt := make([]byte, 0, 65)
		pt = append(pt, 4)
		pt = append(pt, x...)
		pt = append(pt, y...)
		if _, err := ecdh.P256().NewPublicKey(pt); err != nil {
			return nil
		}
		pub := &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(x),
			Y:     new(big.Int).SetBytes(y),
		}
		return &jwk{alg: alg, pub: pub}
	case "OKP":
		if alg != "" && alg != "EdDSA" {
			return nil
		}
		if crv, ok := m["crv"].(string); !ok || crv != "Ed25519" {
			return nil
		}
		x, ok := keyBytes(m["x"])
		if !ok || len(x) != ed25519.PublicKeySize {
			return nil
		}
		return &jwk{alg: alg, pub: ed25519.PublicKey(x)}
	}
	return nil
}

func (k *jwk) verify(alg string, input, sig []byte) bool {
	if k.alg != "" && k.alg != alg {
		return false
	}
	switch alg {
	case "RS256":
		pub, ok := k.pub.(*rsa.PublicKey)
		if !ok {
			return false
		}
		h := sha256.Sum256(input)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig) == nil
	case "ES256":
		pub, ok := k.pub.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return false
		}
		h := sha256.Sum256(input)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		return ecdsa.Verify(pub, h[:], r, s)
	case "EdDSA":
		pub, ok := k.pub.(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
			return false
		}
		return ed25519.Verify(pub, input, sig)
	}
	return false
}
