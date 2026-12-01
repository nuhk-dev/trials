package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxJWKSBytes         = 256 * 1024
	fetchTimeout         = 2 * time.Second
	refreshInterval      = 5 * time.Second
	retryInterval        = time.Second
	unknownFetchInterval = time.Second
	staleAfter           = 20 * time.Second
)

type keyRecord struct {
	obj map[string]any
}

type keyRequest struct {
	kid  string
	done chan struct{}
}

type keyManager struct {
	url    string
	client *http.Client

	mu       sync.RWMutex
	byKid    map[string][]keyRecord
	lastGood time.Time

	requests chan keyRequest

	// Only touched by run.
	lastUnknownFetchEnd time.Time
}

func newKeyManager(url string) *keyManager {
	dialer := &net.Dialer{
		Timeout:   fetchTimeout,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: fetchTimeout,
		TLSHandshakeTimeout:   fetchTimeout,
		ExpectContinueTimeout: time.Second,
	}
	return &keyManager{
		url: url,
		client: &http.Client{
			Transport: transport,
			Timeout:   fetchTimeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		requests: make(chan keyRequest),
	}
}

func (m *keyManager) run() {
	next := time.Now()
	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-timer.C:
			start := time.Now()
			ok := m.fetch()
			end := time.Now()
			if ok {
				next = start.Add(refreshInterval)
			} else {
				next = end.Add(retryInterval)
			}
			resetTimer(timer, next)

		case req := <-m.requests:
			if m.hasKid(req.kid) {
				close(req.done)
				continue
			}
			if !m.lastUnknownFetchEnd.IsZero() &&
				time.Since(m.lastUnknownFetchEnd) < unknownFetchInterval {
				close(req.done)
				continue
			}

			start := time.Now()
			ok := m.fetch()
			end := time.Now()
			m.lastUnknownFetchEnd = end
			if ok {
				next = start.Add(refreshInterval)
			} else {
				next = end.Add(retryInterval)
			}
			resetTimer(timer, next)
			close(req.done)
		}
	}
}

func resetTimer(t *time.Timer, next time.Time) {
	d := time.Until(next)
	if d < 0 {
		d = 0
	}
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	t.Reset(d)
}

func (m *keyManager) fresh() bool {
	m.mu.RLock()
	last := m.lastGood
	m.mu.RUnlock()
	return !last.IsZero() && time.Since(last) < staleAfter
}

func (m *keyManager) hasKid(kid string) bool {
	m.mu.RLock()
	_, ok := m.byKid[kid]
	m.mu.RUnlock()
	return ok
}

func (m *keyManager) lookup(kid string) ([]keyRecord, bool) {
	m.mu.RLock()
	recs, ok := m.byKid[kid]
	m.mu.RUnlock()
	return recs, ok
}

// requestFetch asks the run loop for an immediate fetch and waits for that
// request to be considered. Unknown-kid fetches are coalesced and rate
// limited by the run loop.
func (m *keyManager) requestFetch(kid string) {
	req := keyRequest{kid: kid, done: make(chan struct{})}
	m.requests <- req
	<-req.done
}

func (m *keyManager) fetch() bool {
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.url, nil)
	if err != nil {
		return false
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxJWKSBytes)+1))
	if err != nil || len(body) > maxJWKSBytes {
		return false
	}
	if !utf8.Valid(body) {
		return false
	}

	byKid, ok := parseJWKS(body)
	if !ok {
		return false
	}

	m.mu.Lock()
	m.byKid = byKid
	m.lastGood = time.Now()
	m.mu.Unlock()
	return true
}

func parseJWKS(body []byte) (map[string][]keyRecord, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil || top == nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}

	rawKeys, ok := top["keys"]
	if !ok || firstNonSpace(rawKeys) != '[' {
		return nil, false
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(rawKeys, &arr); err != nil {
		return nil, false
	}

	byKid := make(map[string][]keyRecord)
	for _, rawKey := range arr {
		v, err := parseJSON(rawKey)
		if err != nil {
			continue
		}
		obj, ok := v.(map[string]any)
		if !ok {
			continue
		}
		kid, ok := obj["kid"].(string)
		if !ok || kid == "" {
			continue
		}
		byKid[kid] = append(byKid[kid], keyRecord{obj: obj})
	}
	return byKid, true
}

func firstNonSpace(b []byte) byte {
	for _, c := range b {
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			return c
		}
	}
	return 0
}

func keyForAlg(rec keyRecord, alg string) (any, bool) {
	obj := rec.obj

	if v, ok := obj["alg"]; ok {
		s, ok := v.(string)
		if !ok || s != alg {
			return nil, false
		}
	}
	if v, ok := obj["use"]; ok {
		s, ok := v.(string)
		if !ok || s != "sig" {
			return nil, false
		}
	}

	kty, ok := obj["kty"].(string)
	if !ok {
		return nil, false
	}

	switch alg {
	case "RS256":
		if kty != "RSA" {
			return nil, false
		}
		nBytes, ok := b64Field(obj, "n")
		if !ok {
			return nil, false
		}
		eBytes, ok := b64Field(obj, "e")
		if !ok {
			return nil, false
		}
		n := new(big.Int).SetBytes(nBytes)
		eBig := new(big.Int).SetBytes(eBytes)
		if n.Sign() <= 0 || n.BitLen() < 2048 || n.Bit(0) == 0 {
			return nil, false
		}
		if !eBig.IsInt64() {
			return nil, false
		}
		e := eBig.Int64()
		if e < 3 || e > (1<<31-1) || e%2 == 0 {
			return nil, false
		}
		return &rsa.PublicKey{N: n, E: int(e)}, true

	case "ES256":
		if kty != "EC" {
			return nil, false
		}
		crv, ok := obj["crv"].(string)
		if !ok || crv != "P-256" {
			return nil, false
		}
		xBytes, ok := b64Field(obj, "x")
		if !ok || len(xBytes) != 32 {
			return nil, false
		}
		yBytes, ok := b64Field(obj, "y")
		if !ok || len(yBytes) != 32 {
			return nil, false
		}
		x := new(big.Int).SetBytes(xBytes)
		y := new(big.Int).SetBytes(yBytes)
		curve := elliptic.P256()
		if !curve.IsOnCurve(x, y) {
			return nil, false
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, true

	case "EdDSA":
		if kty != "OKP" {
			return nil, false
		}
		crv, ok := obj["crv"].(string)
		if !ok || crv != "Ed25519" {
			return nil, false
		}
		xBytes, ok := b64Field(obj, "x")
		if !ok || len(xBytes) != ed25519.PublicKeySize {
			return nil, false
		}
		pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(pub, xBytes)
		return pub, true
	}

	return nil, false
}

func b64Field(obj map[string]any, name string) ([]byte, bool) {
	s, ok := obj[name].(string)
	if !ok {
		return nil, false
	}
	return decodeB64URL(s)
}
