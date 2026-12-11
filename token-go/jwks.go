package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"
)

const (
	maxJWKSSize     = 256 * 1024
	fetchTimeout    = 2 * time.Second
	refreshInterval = 5 * time.Second
	retryInterval   = 1 * time.Second
	minFetchSpacing = 1 * time.Second
	stalenessLimit  = 20 * time.Second
)

// pubKey is one usable signing key from the key set.
type pubKey struct {
	alg    string // key's advertised alg, "" when the key does not state one
	rsaKey *rsa.PublicKey
	ecKey  *ecdsa.PublicKey
	edKey  ed25519.PublicKey
}

type keySlot struct {
	key      *pubKey
	poisoned bool // more than one usable key carried this kid
}

// jwksCache holds the last good key set and drives background refreshes.
type jwksCache struct {
	mu          sync.Mutex
	url         string
	client      *http.Client
	keys        map[string]*keySlot
	lastGood    time.Time // wall time of last successful fetch
	gen         uint64    // bumped when any fetch attempt completes
	lastUnknown time.Time // start of the last fetch triggered by an unknown kid
	wantUnknown bool      // an unknown kid is waiting for a fetch
	nextAt      time.Time // when the fetch loop should fetch again
	wake        chan struct{}
	stop        chan struct{}
}

func newCache(url string) *jwksCache {
	return &jwksCache{
		url:  url,
		wake: make(chan struct{}, 1),
		stop: make(chan struct{}),
		client: &http.Client{
			Timeout: fetchTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("redirects are not followed")
			},
		},
	}
}

func (c *jwksCache) close() { close(c.stop) }

// run is the single fetch loop: one fetch at a time. Scheduled refreshes run on
// their own 5s/1s-retry clock; only unknown-kid fetches share the one-per-second
// budget, so a scheduled fetch that just revealed a removed key never makes the
// follow-up fetch wait an extra second (a key no longer in the set must be
// refused within 6s, and refreshes are at most 5s apart).
func (c *jwksCache) run() {
	for {
		c.mu.Lock()
		now := time.Now()
		if now.Before(c.nextAt) {
			d := time.Until(c.nextAt)
			c.mu.Unlock()
			select {
			case <-time.After(d):
			case <-c.wake:
			case <-c.stop:
				return
			}
			continue
		}
		start := now
		if c.wantUnknown {
			c.lastUnknown = start
			c.wantUnknown = false
		}
		c.mu.Unlock()

		ok := c.fetchOnce()

		c.mu.Lock()
		c.gen++
		if ok {
			c.nextAt = start.Add(refreshInterval)
		} else {
			c.nextAt = start.Add(retryInterval)
		}
		c.mu.Unlock()
	}
}

func (c *jwksCache) fetchOnce() bool {
	if c.url == "" {
		return false
	}
	req, err := http.NewRequest(http.MethodGet, c.url, nil)
	if err != nil {
		return false
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSSize+1))
	if err != nil || len(body) > maxJWKSSize {
		return false
	}
	keys, err := parseJWKS(body)
	if err != nil {
		return false
	}
	c.mu.Lock()
	c.keys = keys
	c.lastGood = time.Now()
	c.mu.Unlock()
	return true
}

// lookup returns the slot for kid and whether the set is still fresh.
func (c *jwksCache) lookup(kid string) (*keySlot, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.keys[kid], c.freshLocked()
}

func (c *jwksCache) fresh() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.freshLocked()
}

func (c *jwksCache) freshLocked() bool {
	return !c.lastGood.IsZero() && time.Since(c.lastGood) <= stalenessLimit
}

// requestFetch schedules an out-of-band fetch for an unknown kid, rate limited
// to one fetch per second between all such requests. It returns the generation
// observed before scheduling, for use with waitForFetch.
func (c *jwksCache) requestFetch() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	gen := c.gen
	now := time.Now()
	c.wantUnknown = true
	if c.lastUnknown.IsZero() || now.Sub(c.lastUnknown) >= minFetchSpacing {
		if c.nextAt.After(now) {
			c.nextAt = now
		}
	} else {
		earliest := c.lastUnknown.Add(minFetchSpacing)
		if earliest.Before(c.nextAt) {
			c.nextAt = earliest
		}
	}
	select {
	case c.wake <- struct{}{}:
	default:
	}
	return gen
}

// waitForFetch blocks until a fetch attempt completes after gen, or timeout.
func (c *jwksCache) waitForFetch(gen uint64, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for {
		c.mu.Lock()
		g := c.gen
		c.mu.Unlock()
		if g != gen {
			return
		}
		if !time.Now().Before(deadline) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func parseJWKS(data []byte) (map[string]*keySlot, error) {
	v, err := parseStrict(data)
	if err != nil {
		return nil, err
	}
	root, ok := v.(map[string]interface{})
	if !ok {
		return nil, errors.New("key set is not a JSON object")
	}
	arr, ok := root["keys"].([]interface{})
	if !ok {
		return nil, errors.New("key set has no keys array")
	}
	out := make(map[string]*keySlot)
	for _, e := range arr {
		obj, ok := e.(map[string]interface{})
		if !ok {
			continue
		}
		kid, ok := str(obj["kid"])
		if !ok || kid == "" {
			continue
		}
		k, err := parseJWK(obj)
		if err != nil {
			continue // a broken key does not stop the others being used
		}
		if s, exists := out[kid]; exists {
			s.poisoned = true // two usable keys with one kid make it unusable
			continue
		}
		out[kid] = &keySlot{key: k}
	}
	return out, nil
}

func parseJWK(obj map[string]interface{}) (*pubKey, error) {
	if use, exists := obj["use"]; exists {
		u, ok := str(use)
		if !ok || u != "sig" {
			return nil, errors.New("bad use")
		}
	}
	alg := ""
	if a, exists := obj["alg"]; exists {
		a, ok := str(a)
		if !ok || (a != "RS256" && a != "ES256" && a != "EdDSA") {
			return nil, errors.New("bad alg")
		}
		alg = a
	}
	kty, ok := str(obj["kty"])
	if !ok {
		return nil, errors.New("missing kty")
	}
	switch kty {
	case "RSA":
		nb, ok := decodeB64Field(obj["n"])
		if !ok {
			return nil, errors.New("bad n")
		}
		eb, ok := decodeB64Field(obj["e"])
		if !ok {
			return nil, errors.New("bad e")
		}
		n := new(big.Int).SetBytes(nb)
		e := new(big.Int).SetBytes(eb)
		if n.BitLen() < 2048 || e.Sign() <= 0 || e.BitLen() > 31 || e.Int64() <= 1 {
			return nil, errors.New("bad RSA key")
		}
		return &pubKey{alg: alg, rsaKey: &rsa.PublicKey{N: n, E: int(e.Int64())}}, nil
	case "EC":
		crv, ok := str(obj["crv"])
		if !ok || crv != "P-256" {
			return nil, errors.New("bad crv")
		}
		xb, ok := decodeB64Field(obj["x"])
		if !ok || len(xb) != 32 {
			return nil, errors.New("bad x")
		}
		yb, ok := decodeB64Field(obj["y"])
		if !ok || len(yb) != 32 {
			return nil, errors.New("bad y")
		}
		point := make([]byte, 0, 65)
		point = append(point, 4)
		point = append(point, xb...)
		point = append(point, yb...)
		if _, err := ecdh.P256().NewPublicKey(point); err != nil {
			return nil, errors.New("point not on P-256")
		}
		return &pubKey{alg: alg, ecKey: &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xb),
			Y:     new(big.Int).SetBytes(yb),
		}}, nil
	case "OKP":
		crv, ok := str(obj["crv"])
		if !ok || crv != "Ed25519" {
			return nil, errors.New("bad crv")
		}
		xb, ok := decodeB64Field(obj["x"])
		if !ok || len(xb) != 32 {
			return nil, errors.New("bad x")
		}
		return &pubKey{alg: alg, edKey: ed25519.PublicKey(xb)}, nil
	}
	return nil, errors.New("bad kty")
}
