package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxJWKSBytes   = 256 * 1024
	fetchTimeout   = 2 * time.Second
	refreshEvery   = 5 * time.Second
	retryEvery     = time.Second
	staleAfter     = 20 * time.Second
	unknownKidRate = time.Second
)

type parsedJWK struct {
	kid      string
	kty      string
	use      *string
	alg      *string
	rsaKey   *rsa.PublicKey
	ecKey    *ecdsa.PublicKey
	edKey    ed25519.PublicKey
	parseErr bool
}

type keySet struct {
	byKid map[string][]*parsedJWK
}

func (ks *keySet) has(kid string) bool {
	if ks == nil {
		return false
	}
	_, present := ks.byKid[kid]
	return present
}

// usable returns the single key for kid if it is valid for alg. A kid with
// more than one entry is unusable.
func (ks *keySet) usable(kid, alg string) *parsedJWK {
	if ks == nil {
		return nil
	}
	entries := ks.byKid[kid]
	if len(entries) != 1 {
		return nil
	}
	key := entries[0]
	if key == nil || key.parseErr {
		return nil
	}
	if key.alg != nil && *key.alg != alg {
		return nil
	}
	if key.use != nil && *key.use != "sig" {
		return nil
	}
	switch alg {
	case "RS256":
		if key.rsaKey == nil {
			return nil
		}
	case "ES256":
		if key.ecKey == nil {
			return nil
		}
	case "EdDSA":
		if key.edKey == nil {
			return nil
		}
	default:
		return nil
	}
	return key
}

type keyManager struct {
	url    string
	client *http.Client

	mu             sync.Mutex
	cur            *keySet
	lastGood       time.Time
	lastFetchOK    bool
	fetching       bool
	fetchDone      chan struct{}
	lastUnknownReq time.Time
}

func newKeyManager(url string) *keyManager {
	return &keyManager{
		url: url,
		client: &http.Client{
			Timeout: fetchTimeout,
			Transport: &http.Transport{
				// Never route key fetches through an environment proxy.
				Proxy: nil,
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// run fetches at start, then every 5 seconds after a good fetch, or every
// second after a failed one.
func (m *keyManager) run() {
	for {
		start := time.Now()
		ok := m.fetchNow()
		delay := retryEvery
		if ok {
			delay = refreshEvery - time.Since(start)
		}
		if delay < 0 {
			delay = 0
		}
		time.Sleep(delay)
	}
}

func (m *keyManager) fetchNow() bool {
	m.mu.Lock()
	if m.fetching {
		done := m.fetchDone
		m.mu.Unlock()
		<-done
		m.mu.Lock()
		ok := m.lastFetchOK
		m.mu.Unlock()
		return ok
	}
	done := m.startFetchLocked()
	m.mu.Unlock()
	return m.finishFetch(done)
}

// fetchForUnknownKid causes at most one fetch per second across all unknown
// kids, waiting for an in-flight fetch first.
func (m *keyManager) fetchForUnknownKid(kid string) {
	for attempt := 0; attempt < 3; attempt++ {
		m.mu.Lock()
		if m.fetching {
			done := m.fetchDone
			m.mu.Unlock()
			<-done
			if m.knownKid(kid) {
				return
			}
			continue
		}
		if !m.lastUnknownReq.IsZero() && time.Since(m.lastUnknownReq) < unknownKidRate {
			m.mu.Unlock()
			return
		}
		m.lastUnknownReq = time.Now()
		done := m.startFetchLocked()
		m.mu.Unlock()
		m.finishFetch(done)
		return
	}
}

func (m *keyManager) startFetchLocked() chan struct{} {
	m.fetching = true
	done := make(chan struct{})
	m.fetchDone = done
	return done
}

func (m *keyManager) finishFetch(done chan struct{}) bool {
	ks, err := m.fetchKeySet()

	m.mu.Lock()
	ok := err == nil
	if ok {
		m.cur = ks
		m.lastGood = time.Now()
	}
	m.lastFetchOK = ok
	m.fetching = false
	m.fetchDone = nil
	m.mu.Unlock()

	close(done)
	return ok
}

func (m *keyManager) snapshot() (*keySet, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fresh := !m.lastGood.IsZero() && time.Since(m.lastGood) < staleAfter
	return m.cur, fresh
}

func (m *keyManager) knownKid(kid string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cur != nil && m.cur.has(kid)
}

func (m *keyManager) fetchKeySet() (*keySet, error) {
	req, err := http.NewRequest(http.MethodGet, m.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxJWKSBytes {
		return nil, errors.New("jwks too large")
	}
	return parseKeySet(body)
}

func parseKeySet(body []byte) (*keySet, error) {
	if !utf8.Valid(body) {
		return nil, errors.New("jwks is not valid UTF-8")
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	if doc == nil {
		return nil, errors.New("jwks is not an object")
	}
	keysRaw, present := doc["keys"]
	if !present {
		return nil, errors.New("jwks has no keys")
	}
	trimmed := bytes.TrimSpace(keysRaw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, errors.New("jwks keys is not an array")
	}
	var raws []json.RawMessage
	if err := json.Unmarshal(trimmed, &raws); err != nil {
		return nil, err
	}

	ks := &keySet{byKid: make(map[string][]*parsedJWK)}
	for _, raw := range raws {
		elem := bytes.TrimSpace(raw)
		// RFC 7517: "keys" is an array of JWK objects. An element that is
		// not a JSON object makes the whole document an invalid key set, so
		// the caller must keep the previous good set. A malformed object is
		// a bad key only; it is recorded (or skipped) without invalidating
		// the rest of the set.
		if len(elem) == 0 || elem[0] != '{' {
			return nil, errors.New("jwks key is not an object")
		}
		key := parseJWK(elem)
		if key == nil {
			continue
		}
		ks.byKid[key.kid] = append(ks.byKid[key.kid], key)
	}
	return ks, nil
}

func parseJWK(raw json.RawMessage) *parsedJWK {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return nil
	}
	kidRaw, present := fields["kid"]
	if !present {
		return nil
	}
	kid, ok := jsonString(kidRaw)
	if !ok || kid == "" {
		return nil
	}

	key := &parsedJWK{kid: kid}

	ktyRaw, present := fields["kty"]
	if !present {
		key.parseErr = true
	} else if kty, ok := jsonString(ktyRaw); ok {
		key.kty = kty
	} else {
		key.parseErr = true
	}

	if algRaw, present := fields["alg"]; present {
		alg, ok := jsonString(algRaw)
		if !ok {
			key.parseErr = true
		} else {
			key.alg = &alg
		}
	}
	if useRaw, present := fields["use"]; present {
		use, ok := jsonString(useRaw)
		if !ok {
			key.parseErr = true
		} else {
			key.use = &use
		}
	}

	if key.parseErr {
		return key
	}

	switch key.kty {
	case "RSA":
		parseRSAJWK(fields, key)
	case "EC":
		parseECJWK(fields, key)
	case "OKP":
		parseOKPJWK(fields, key)
	default:
		key.parseErr = true
	}
	return key
}

func fieldString(fields map[string]json.RawMessage, name string) (string, bool) {
	raw, present := fields[name]
	if !present {
		return "", false
	}
	return jsonString(raw)
}

func decodeJWKBase64(s string) ([]byte, bool) {
	for i := 0; i < len(s); i++ {
		if !isBase64URLByte(s[i]) {
			return nil, false
		}
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, false
	}
	return b, true
}

func parseRSAJWK(fields map[string]json.RawMessage, key *parsedJWK) {
	nStr, ok := fieldString(fields, "n")
	if !ok {
		key.parseErr = true
		return
	}
	eStr, ok := fieldString(fields, "e")
	if !ok {
		key.parseErr = true
		return
	}
	nBytes, ok := decodeJWKBase64(nStr)
	if !ok {
		key.parseErr = true
		return
	}
	eBytes, ok := decodeJWKBase64(eStr)
	if !ok {
		key.parseErr = true
		return
	}

	n := new(big.Int).SetBytes(nBytes)
	if n.Sign() <= 0 || n.BitLen() < 2048 {
		key.parseErr = true
		return
	}
	eBig := new(big.Int).SetBytes(eBytes)
	if !eBig.IsInt64() {
		key.parseErr = true
		return
	}
	e := eBig.Int64()
	if e < 3 || e > math.MaxInt32 {
		key.parseErr = true
		return
	}
	key.rsaKey = &rsa.PublicKey{N: n, E: int(e)}
}

func parseECJWK(fields map[string]json.RawMessage, key *parsedJWK) {
	crv, ok := fieldString(fields, "crv")
	if !ok || crv != "P-256" {
		key.parseErr = true
		return
	}
	xStr, ok := fieldString(fields, "x")
	if !ok {
		key.parseErr = true
		return
	}
	yStr, ok := fieldString(fields, "y")
	if !ok {
		key.parseErr = true
		return
	}
	xBytes, ok := decodeJWKBase64(xStr)
	if !ok {
		key.parseErr = true
		return
	}
	yBytes, ok := decodeJWKBase64(yStr)
	if !ok {
		key.parseErr = true
		return
	}

	x := new(big.Int).SetBytes(xBytes)
	y := new(big.Int).SetBytes(yBytes)
	curve := elliptic.P256()
	if !curve.IsOnCurve(x, y) {
		key.parseErr = true
		return
	}
	key.ecKey = &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
}

func parseOKPJWK(fields map[string]json.RawMessage, key *parsedJWK) {
	crv, ok := fieldString(fields, "crv")
	if !ok || crv != "Ed25519" {
		key.parseErr = true
		return
	}
	xStr, ok := fieldString(fields, "x")
	if !ok {
		key.parseErr = true
		return
	}
	xBytes, ok := decodeJWKBase64(xStr)
	if !ok || len(xBytes) != ed25519.PublicKeySize {
		key.parseErr = true
		return
	}
	pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pub, xBytes)
	key.edKey = pub
}
