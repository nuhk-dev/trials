package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"
)

const maxTokenLen = 8192

// decodeB64 decodes base64url without padding and only accepts the one
// canonical spelling: correct length, and zero unused bits (re-encoding the
// result must reproduce the input exactly).
func decodeB64(s string) ([]byte, bool) {
	if s == "" {
		return nil, false
	}
	data, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, false
	}
	if base64.RawURLEncoding.EncodeToString(data) != s {
		return nil, false
	}
	return data, true
}

func decodeB64Field(v interface{}) ([]byte, bool) {
	s, ok := str(v)
	if !ok {
		return nil, false
	}
	data, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, false
	}
	return data, true
}

func str(v interface{}) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func has(m map[string]interface{}, k string) bool {
	_, ok := m[k]
	return ok
}

// num accepts only a JSON number that is finite, >= 0 and fits in a float64.
func num(v interface{}) (float64, bool) {
	jn, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(jn.String(), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
		return 0, false
	}
	return f, true
}

// verify checks a signature over signing under this key for the token's alg.
func (k *pubKey) verify(alg string, signing, sig []byte) bool {
	if k.alg != "" && k.alg != alg {
		return false
	}
	sum := sha256.Sum256(signing)
	switch alg {
	case "RS256":
		if k.rsaKey == nil {
			return false
		}
		return rsa.VerifyPKCS1v15(k.rsaKey, crypto.SHA256, sum[:], sig) == nil
	case "ES256":
		if k.ecKey == nil || len(sig) != 64 {
			return false
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		n := k.ecKey.Params().N
		if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 {
			return false
		}
		return ecdsa.Verify(k.ecKey, sum[:], r, s)
	case "EdDSA":
		if k.edKey == nil {
			return false
		}
		return ed25519.Verify(k.edKey, signing, sig)
	}
	return false
}

// evaluate is the whole decision. It returns an HTTP status and, on 200, the
// subject. Anything wrong or unclear answers 401; 503 is reserved for the
// clock and an out-of-date key set.
func (s *server) evaluate(token, action, camera string, now float64) (int, string) {
	if !s.cache.fresh() {
		return 503, ""
	}
	if len(token) == 0 || len(token) > maxTokenLen {
		return 401, ""
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return 401, ""
	}
	hb, ok := decodeB64(parts[0])
	if !ok {
		return 401, ""
	}
	pb, ok := decodeB64(parts[1])
	if !ok {
		return 401, ""
	}
	sig, ok := decodeB64(parts[2])
	if !ok {
		return 401, ""
	}
	hv, err := parseStrict(hb)
	if err != nil {
		return 401, ""
	}
	header, ok := hv.(map[string]interface{})
	if !ok {
		return 401, ""
	}
	alg, ok := str(header["alg"])
	if !ok || (alg != "RS256" && alg != "ES256" && alg != "EdDSA") {
		return 401, ""
	}
	typ, ok := str(header["typ"])
	if !ok || !strings.EqualFold(typ, "at+jwt") {
		return 401, ""
	}
	kid, ok := str(header["kid"])
	if !ok || kid == "" {
		return 401, ""
	}
	if has(header, "crit") {
		return 401, ""
	}
	// jku, jwk, x5u and x5c are never *used*: no URL here is ever fetched and
	// no embedded key material is ever trusted, but their mere presence is not
	// a reason to refuse a token that verifies under the key set. An attacker
	// signing with their own key fails verification against the real kid.

	slot, status := s.resolveKey(kid)
	if status != 0 {
		return status, ""
	}
	if slot.poisoned {
		return 401, ""
	}
	if !slot.key.verify(alg, []byte(parts[0]+"."+parts[1]), sig) {
		return 401, ""
	}

	pv, err := parseStrict(pb)
	if err != nil {
		return 401, ""
	}
	payload, ok := pv.(map[string]interface{})
	if !ok {
		return 401, ""
	}
	iss, ok := str(payload["iss"])
	if !ok || iss != s.cfg.Issuer {
		return 401, ""
	}
	switch aud := payload["aud"].(type) {
	case string:
		if aud != s.cfg.Audience {
			return 401, ""
		}
	case []interface{}:
		found := false
		for _, e := range aud {
			es, ok := str(e)
			if !ok {
				return 401, ""
			}
			if es == s.cfg.Audience {
				found = true
			}
		}
		if !found {
			return 401, ""
		}
	default:
		return 401, ""
	}
	sub, ok := str(payload["sub"])
	if !ok || sub == "" {
		return 401, ""
	}
	exp, ok := num(payload["exp"])
	if !ok {
		return 401, ""
	}
	iat, ok := num(payload["iat"])
	if !ok {
		return 401, ""
	}
	var nbf float64
	hasNbf := false
	if v, exists := payload["nbf"]; exists {
		nbf, ok = num(v)
		if !ok {
			return 401, ""
		}
		hasNbf = true
	}
	if now >= exp+30 { // refused from exp + 30 on
		return 401, ""
	}
	if hasNbf && now < nbf-30 { // refused before nbf - 30
		return 401, ""
	}
	if iat > now+30 { // refused if iat is more than 30 in the future
		return 401, ""
	}
	if exp > iat+3600 { // refused if exp is more than 3600 after iat
		return 401, ""
	}
	grants, ok := payload["grants"].([]interface{})
	if !ok {
		return 401, ""
	}
	matched := false
	for _, g := range grants {
		gm, ok := g.(map[string]interface{})
		if !ok || len(gm) != 2 {
			return 401, ""
		}
		ga, ok1 := str(gm["action"])
		gc, ok2 := str(gm["camera"])
		if !ok1 || !ok2 {
			return 401, ""
		}
		if !matched && ga == action && (gc == camera || gc == "*") {
			matched = true
		}
	}
	if !matched {
		return 403, ""
	}
	return 200, sub
}

// resolveKey finds the key for kid, triggering an immediate key set fetch (and
// waiting for it) when the kid is unknown, then refusing if it is still absent.
func (s *server) resolveKey(kid string) (*keySlot, int) {
	slot, fresh := s.cache.lookup(kid)
	if !fresh {
		return nil, 503
	}
	if slot != nil {
		return slot, 0
	}
	gen := s.cache.requestFetch()
	s.cache.waitForFetch(gen, 3*time.Second)
	slot, fresh = s.cache.lookup(kid)
	if !fresh {
		return nil, 503
	}
	if slot == nil {
		return nil, 401
	}
	return slot, 0
}

var errClock = errors.New("bad clock file")
