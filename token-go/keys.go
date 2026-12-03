package main

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxKeySetBytes = 256 * 1024
	fetchTimeout   = 2 * time.Second
	refreshEvery   = 5 * time.Second
	retryEvery     = 1 * time.Second
	minFetchGap    = 1 * time.Second
	staleAfter     = 20 * time.Second
	maxKidWait     = 5 * time.Second
)

// keyEntry is one usable (or deliberately unusable) key for a kid.
type keyEntry struct {
	bad    bool
	hasAlg bool
	alg    string
	rsaKey *rsa.PublicKey
	ecKey  *ecdsa.PublicKey
	edKey  ed25519.PublicKey
}

type keySet struct {
	m map[string]*keyEntry
}

func keyB64(v any) ([]byte, bool) {
	s, ok := v.(string)
	if !ok {
		return nil, false
	}
	s = strings.TrimRight(s, "=")
	if s == "" || !b64Chars(s) || len(s)%4 == 1 {
		return nil, false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, false
	}
	return b, true
}

func parseJWK(ko map[string]any) *keyEntry {
	bad := &keyEntry{bad: true}
	e := &keyEntry{}
	if u, present := ko["use"]; present {
		s, ok := u.(string)
		if !ok || s != "sig" {
			return bad
		}
	}
	if a, present := ko["alg"]; present {
		s, ok := a.(string)
		if !ok {
			return bad
		}
		e.hasAlg = true
		e.alg = s
	}
	kty, _ := ko["kty"].(string)
	switch kty {
	case "RSA":
		nb, ok1 := keyB64(ko["n"])
		eb, ok2 := keyB64(ko["e"])
		if !ok1 || !ok2 || len(eb) > 4 {
			return bad
		}
		n := new(big.Int).SetBytes(nb)
		if n.BitLen() < 2048 || n.BitLen() > 16384 || n.Bit(0) == 0 {
			return bad
		}
		var ev int64
		for _, c := range eb {
			ev = ev<<8 | int64(c)
		}
		if ev < 3 || ev&1 == 0 || ev > 1<<31-1 {
			return bad
		}
		e.rsaKey = &rsa.PublicKey{N: n, E: int(ev)}
	case "EC":
		crv, _ := ko["crv"].(string)
		if crv != "P-256" {
			return bad
		}
		xb, ok1 := keyB64(ko["x"])
		yb, ok2 := keyB64(ko["y"])
		if !ok1 || !ok2 || len(xb) != 32 || len(yb) != 32 {
			return bad
		}
		pt := make([]byte, 0, 65)
		pt = append(pt, 4)
		pt = append(pt, xb...)
		pt = append(pt, yb...)
		if _, err := ecdh.P256().NewPublicKey(pt); err != nil {
			return bad
		}
		e.ecKey = &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xb),
			Y:     new(big.Int).SetBytes(yb),
		}
	case "OKP":
		crv, _ := ko["crv"].(string)
		if crv != "Ed25519" {
			return bad
		}
		xb, ok := keyB64(ko["x"])
		if !ok || len(xb) != ed25519.PublicKeySize {
			return bad
		}
		e.edKey = ed25519.PublicKey(xb)
	default:
		return bad
	}
	return e
}

func parseKeySet(b []byte) (*keySet, error) {
	v, err := parseStrictJSON(b)
	if err != nil {
		return nil, err
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("key set is not an object")
	}
	arr, ok := obj["keys"].([]any)
	if !ok {
		return nil, errors.New("key set has no keys array")
	}
	counts := map[string]int{}
	m := map[string]*keyEntry{}
	for _, item := range arr {
		ko, ok := item.(map[string]any)
		if !ok {
			continue
		}
		kid, ok := ko["kid"].(string)
		if !ok || kid == "" {
			continue
		}
		counts[kid]++
		m[kid] = parseJWK(ko)
	}
	for kid, c := range counts {
		if c > 1 {
			m[kid] = &keyEntry{bad: true}
		}
	}
	return &keySet{m: m}, nil
}

// verifySig checks the signature with the key, requiring the key kind that
// alg needs and a matching key alg if the key states one.
func verifySig(e *keyEntry, alg string, input, sig []byte) bool {
	if e == nil || e.bad {
		return false
	}
	if e.hasAlg && e.alg != alg {
		return false
	}
	switch alg {
	case "RS256":
		if e.rsaKey == nil {
			return false
		}
		h := sha256.Sum256(input)
		return rsa.VerifyPKCS1v15(e.rsaKey, crypto.SHA256, h[:], sig) == nil
	case "ES256":
		if e.ecKey == nil || len(sig) != 64 {
			return false
		}
		h := sha256.Sum256(input)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		return ecdsa.Verify(e.ecKey, h[:], r, s)
	case "EdDSA":
		if e.edKey == nil || len(e.edKey) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
			return false
		}
		return ed25519.Verify(e.edKey, input, sig)
	}
	return false
}

// keyStore owns the key set and the single fetcher goroutine.
type keyStore struct {
	url    string
	client *http.Client
	cur    atomic.Pointer[keySet]

	mu       sync.Mutex
	hasGood  bool
	lastGood time.Time
	started  uint64
	done     uint64
	doneCh   chan struct{}
	demand   bool
	wake     chan struct{}
}

func newKeyStore(url string) *keyStore {
	tr := &http.Transport{
		Proxy:                 nil,
		ResponseHeaderTimeout: fetchTimeout,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
	}
	return &keyStore{
		url: url,
		client: &http.Client{
			Transport: tr,
			Timeout:   fetchTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		doneCh: make(chan struct{}),
		wake:   make(chan struct{}, 1),
	}
}

func (k *keyStore) fetch() (*keySet, error) {
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := k.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("key server status not 200")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxKeySetBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxKeySetBytes {
		return nil, errors.New("key set too large")
	}
	return parseKeySet(body)
}

// run fetches at start, every 5 s after a good fetch, every 1 s after a
// failure, and sooner on demand, never starting two fetches within 1 s.
func (k *keyStore) run() {
	var lastStart time.Time
	next := time.Now()
	for {
		k.mu.Lock()
		demand := k.demand
		k.mu.Unlock()
		at := next
		if demand {
			if d := lastStart.Add(minFetchGap); d.Before(at) {
				at = d
			}
		}
		if wait := time.Until(at); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-t.C:
			case <-k.wake:
				t.Stop()
			}
			continue
		}
		start := time.Now()
		lastStart = start
		k.mu.Lock()
		k.started++
		k.demand = false
		k.mu.Unlock()

		ks, err := k.fetch()

		k.mu.Lock()
		if err == nil && ks != nil {
			k.cur.Store(ks)
			k.hasGood = true
			k.lastGood = time.Now()
			next = start.Add(refreshEvery)
		} else {
			next = start.Add(retryEvery)
		}
		k.done++
		close(k.doneCh)
		k.doneCh = make(chan struct{})
		k.mu.Unlock()
	}
}

// fresh reports whether a good fetch completed within the last 20 s.
func (k *keyStore) fresh() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.hasGood && time.Since(k.lastGood) < staleAfter
}

func (k *keyStore) lookup(kid string) (*keyEntry, bool) {
	ks := k.cur.Load()
	if ks == nil {
		return nil, false
	}
	e, ok := ks.m[kid]
	return e, ok
}

// waitForFetch asks for a fetch that starts after now and waits for it to
// finish (bounded, and abandoned if the client goes away).
func (k *keyStore) waitForFetch(ctx context.Context) {
	k.mu.Lock()
	target := k.started + 1
	k.demand = true
	k.mu.Unlock()
	select {
	case k.wake <- struct{}{}:
	default:
	}
	deadline := time.NewTimer(maxKidWait)
	defer deadline.Stop()
	for {
		k.mu.Lock()
		if k.done >= target {
			k.mu.Unlock()
			return
		}
		ch := k.doneCh
		k.mu.Unlock()
		select {
		case <-ch:
		case <-deadline.C:
			return
		case <-ctx.Done():
			return
		}
	}
}
