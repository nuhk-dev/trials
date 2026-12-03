package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxJWKSBytes   = 256 * 1024
	fetchTimeout   = 2 * time.Second
	refreshEvery   = 5 * time.Second
	retryEvery     = 1 * time.Second
	demandInterval = 1 * time.Second
	staleAfter     = 20 * time.Second
)

// jwkEntry is a usable verification key. A nil *jwkEntry in a key set means
// the kid is present but unusable (bad key, or kid used more than once).
type jwkEntry struct {
	kind string // the JWS alg this key serves: RS256, ES256 or EdDSA
	rsa  *rsa.PublicKey
	ec   *ecdsa.PublicKey
	ed   ed25519.PublicKey
}

type keySet struct {
	keys map[string]*jwkEntry
}

type snapshot struct {
	set    *keySet
	goodAt time.Time // start time of the fetch that produced set
	seq    uint64
}

type demand struct {
	done chan struct{}
}

type fetcher struct {
	url    string
	client *http.Client

	seq     atomic.Uint64
	applyMu sync.Mutex
	snap    atomic.Pointer[snapshot]

	dmu        sync.Mutex
	next       *demand // on-demand fetch scheduled but not yet started
	lastDemand time.Time
}

func newFetcher(url string) *fetcher {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.ResponseHeaderTimeout = fetchTimeout
	return &fetcher{
		url: url,
		client: &http.Client{
			Transport: tr,
			Timeout:   fetchTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// current returns the key set if a good fetch happened within the last 20s.
func (f *fetcher) current() (*keySet, bool) {
	s := f.snap.Load()
	if s == nil || time.Since(s.goodAt) >= staleAfter {
		return nil, false
	}
	return s.set, true
}

// run fetches at start, every 5s after success, every 1s after failure.
func (f *fetcher) run() {
	for {
		start := time.Now()
		wait := refreshEvery
		if !f.fetchOnce() {
			wait = retryEvery
		}
		if d := time.Until(start.Add(wait)); d > 0 {
			time.Sleep(d)
		}
	}
}

// awaitFresh triggers (or joins) an on-demand fetch for an unknown kid and
// waits for it. On-demand fetches start at most once a second in total.
func (f *fetcher) awaitFresh(ctx context.Context) {
	f.dmu.Lock()
	d := f.next
	if d == nil {
		d = &demand{done: make(chan struct{})}
		f.next = d
		delay := time.Until(f.lastDemand.Add(demandInterval))
		if delay < 0 {
			delay = 0
		}
		go f.runDemand(d, delay)
	}
	f.dmu.Unlock()
	select {
	case <-d.done:
	case <-ctx.Done():
	}
}

func (f *fetcher) runDemand(d *demand, delay time.Duration) {
	if delay > 0 {
		time.Sleep(delay)
	}
	f.dmu.Lock()
	f.next = nil
	f.lastDemand = time.Now()
	f.dmu.Unlock()
	f.fetchOnce()
	close(d.done)
}

func (f *fetcher) fetchOnce() bool {
	seq := f.seq.Add(1)
	start := time.Now()
	ks, err := f.download()
	if err != nil {
		return false
	}
	f.applyMu.Lock()
	cur := f.snap.Load()
	if cur == nil || seq > cur.seq {
		f.snap.Store(&snapshot{set: ks, goodAt: start, seq: seq})
	}
	f.applyMu.Unlock()
	return true
}

func (f *fetcher) download() (*keySet, error) {
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("status not 200")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxJWKSBytes {
		return nil, errors.New("key set too large")
	}
	return parseJWKS(body)
}

// parseJWKS accepts only a well-formed key set: strict JSON (valid UTF-8, no
// repeated names), an object whose "keys" is an array of objects, holding at
// least one usable key. Anything else is a failed fetch, so the last good set
// is kept. Individual bad keys inside a valid set are just left unusable.
func parseJWKS(data []byte) (*keySet, error) {
	v, err := parseStrict(data)
	if err != nil {
		return nil, errors.New("key set is not valid JSON")
	}
	top, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("key set is not an object")
	}
	arr, ok := top["keys"].([]any)
	if !ok {
		return nil, errors.New("keys is not an array")
	}
	ks := &keySet{keys: make(map[string]*jwkEntry)}
	counts := make(map[string]int)
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, errors.New("key is not an object")
		}
		kid, ent := parseJWK(m)
		if kid == "" {
			continue
		}
		counts[kid]++
		ks.keys[kid] = ent
	}
	usable := 0
	for kid, c := range counts {
		if c > 1 {
			ks.keys[kid] = nil
		} else if ks.keys[kid] != nil {
			usable++
		}
	}
	if usable == 0 {
		return nil, errors.New("key set has no usable key")
	}
	return ks, nil
}

// parseJWK returns the key's kid ("" if none) and the usable key, or nil if
// the key breaks any rule.
func parseJWK(m map[string]any) (string, *jwkEntry) {
	kid, _ := m["kid"].(string)
	if kid == "" {
		return "", nil
	}
	return kid, buildKey(m)
}

func buildKey(m map[string]any) *jwkEntry {
	stated, hasAlg := "", false
	if a, present := m["alg"]; present {
		s, ok := a.(string)
		if !ok {
			return nil
		}
		stated, hasAlg = s, true
	}
	if u, present := m["use"]; present {
		s, ok := u.(string)
		if !ok || s != "sig" {
			return nil
		}
	}
	kty, _ := m["kty"].(string)
	var ent jwkEntry
	switch kty {
	case "RSA":
		nb, ok1 := b64Field(m, "n")
		eb, ok2 := b64Field(m, "e")
		if !ok1 || !ok2 {
			return nil
		}
		n := new(big.Int).SetBytes(nb)
		e := new(big.Int).SetBytes(eb)
		if n.BitLen() < 2048 || n.BitLen() > 16384 {
			return nil
		}
		if e.BitLen() > 31 || e.Int64() < 3 || e.Bit(0) == 0 {
			return nil
		}
		ent.kind = "RS256"
		ent.rsa = &rsa.PublicKey{N: n, E: int(e.Int64())}
	case "EC":
		if crv, _ := m["crv"].(string); crv != "P-256" {
			return nil
		}
		xb, ok1 := b64Field(m, "x")
		yb, ok2 := b64Field(m, "y")
		if !ok1 || !ok2 || len(xb) != 32 || len(yb) != 32 {
			return nil
		}
		pt := make([]byte, 0, 65)
		pt = append(pt, 4)
		pt = append(pt, xb...)
		pt = append(pt, yb...)
		if _, err := ecdh.P256().NewPublicKey(pt); err != nil {
			return nil
		}
		ent.kind = "ES256"
		ent.ec = &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xb),
			Y:     new(big.Int).SetBytes(yb),
		}
	case "OKP":
		if crv, _ := m["crv"].(string); crv != "Ed25519" {
			return nil
		}
		xb, ok := b64Field(m, "x")
		if !ok || len(xb) != ed25519.PublicKeySize {
			return nil
		}
		ent.kind = "EdDSA"
		ent.ed = ed25519.PublicKey(xb)
	default:
		return nil
	}
	if hasAlg && stated != ent.kind {
		return nil
	}
	return &ent
}

func b64Field(m map[string]any, name string) ([]byte, bool) {
	s, ok := m[name].(string)
	if !ok || s == "" {
		return nil, false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, false
	}
	return b, true
}
