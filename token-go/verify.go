package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxTokenLen = 8192

const (
	resOK = iota
	resForbidden
	resBadToken
)

type grant struct {
	action string
	camera string
}

var b64url = base64.RawURLEncoding

// decodeB64Canonical decodes base64url without padding, accepting only the
// canonical spelling: no '+', '/', '=' and all unused bits zero.
func decodeB64Canonical(s string) ([]byte, bool) {
	if s == "" {
		return nil, true
	}
	b, err := b64url.DecodeString(s)
	if err != nil {
		return nil, false
	}
	if b64url.EncodeToString(b) != s {
		return nil, false
	}
	return b, true
}

// verify checks a compact JWS token and the grant match.
func (s *server) verify(token, act, cam string, now int64) (string, int) {
	if len(token) == 0 || len(token) > maxTokenLen {
		return "", resBadToken
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", resBadToken
	}
	hb, ok := decodeB64Canonical(parts[0])
	if !ok || len(hb) == 0 {
		return "", resBadToken
	}
	pb, ok := decodeB64Canonical(parts[1])
	if !ok || len(pb) == 0 {
		return "", resBadToken
	}
	sig, ok := decodeB64Canonical(parts[2])
	if !ok {
		return "", resBadToken
	}
	if !utf8.Valid(hb) || !utf8.Valid(pb) {
		return "", resBadToken
	}

	hv, err := parseJSONStrict(hb)
	h, ok := hv.(map[string]any)
	if err != nil || !ok {
		return "", resBadToken
	}
	alg, kid, ok := checkHeader(h)
	if !ok {
		return "", resBadToken
	}
	pv, err := parseJSONStrict(pb)
	p, ok := pv.(map[string]any)
	if err != nil || !ok {
		return "", resBadToken
	}

	key, state := s.store.lookup(kid, alg)
	if state == keyUnknown {
		// One immediate, rate-limited fetch; the check waits for it.
		s.store.refreshForKid()
		key, state = s.store.lookup(kid, alg)
	}
	if state != keyFound {
		return "", resBadToken
	}

	input := []byte(token[:len(parts[0])+1+len(parts[1])])
	if !verifySig(alg, key, input, sig) {
		return "", resBadToken
	}

	sub, grants, ok := checkClaims(p, now, s.cfg.issuer, s.cfg.audience)
	if !ok {
		return "", resBadToken
	}
	for _, g := range grants {
		if g.action == act && (g.camera == cam || g.camera == "*") {
			return sub, resOK
		}
	}
	return sub, resForbidden
}

// checkHeader enforces the header rules: alg, typ, kid, no crit.
func checkHeader(h map[string]any) (alg, kid string, ok bool) {
	alg, ok = h["alg"].(string)
	if !ok || (alg != "RS256" && alg != "ES256" && alg != "EdDSA") {
		return "", "", false
	}
	typ, ok := h["typ"].(string)
	if !ok || !strings.EqualFold(typ, "at+jwt") {
		return "", "", false
	}
	kid, ok = h["kid"].(string)
	if !ok || kid == "" {
		return "", "", false
	}
	if _, has := h["crit"]; has {
		return "", "", false
	}
	return alg, kid, true
}

// checkClaims enforces the payload rules and returns the grant list.
func checkClaims(p map[string]any, now int64, issuer, audience string) (string, []grant, bool) {
	iss, ok := p["iss"].(string)
	if !ok || iss != issuer {
		return "", nil, false
	}
	sub, ok := p["sub"].(string)
	if !ok || sub == "" {
		return "", nil, false
	}
	switch a := p["aud"].(type) {
	case string:
		if a != audience {
			return "", nil, false
		}
	case []any:
		found := false
		for _, e := range a {
			s, ok := e.(string)
			if !ok {
				return "", nil, false
			}
			if s == audience {
				found = true
			}
		}
		if !found {
			return "", nil, false
		}
	default:
		return "", nil, false
	}

	exp, ok := jsonNum(p["exp"])
	if !ok {
		return "", nil, false
	}
	iat, ok := jsonNum(p["iat"])
	if !ok {
		return "", nil, false
	}
	n := float64(now)
	if n >= exp+30 {
		return "", nil, false
	}
	if v, present := p["nbf"]; present {
		nbf, ok := jsonNum(v)
		if !ok {
			return "", nil, false
		}
		if n < nbf-30 {
			return "", nil, false
		}
	}
	if iat > n+30 {
		return "", nil, false
	}
	if exp > iat+3600 {
		return "", nil, false
	}

	gv, ok := p["grants"].([]any)
	if !ok {
		return "", nil, false
	}
	grants := make([]grant, 0, len(gv))
	for _, item := range gv {
		gm, ok := item.(map[string]any)
		if !ok || len(gm) != 2 {
			return "", nil, false
		}
		a, ok := gm["action"].(string)
		if !ok {
			return "", nil, false
		}
		c, ok := gm["camera"].(string)
		if !ok {
			return "", nil, false
		}
		grants = append(grants, grant{action: a, camera: c})
	}
	return sub, grants, true
}

// jsonNum requires a JSON number that is finite and >= 0.
func jsonNum(v any) (float64, bool) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(num.String(), 64)
	if err != nil {
		return 0, false
	}
	if math.IsInf(f, 0) || math.IsNaN(f) || f < 0 {
		return 0, false
	}
	return f, true
}

func verifySig(alg string, key any, input, sig []byte) bool {
	sum := sha256.Sum256(input)
	switch alg {
	case "RS256":
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return false
		}
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) == nil
	case "ES256":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() || len(sig) != 64 {
			return false
		}
		r := new(big.Int).SetBytes(sig[:32])
		ss := new(big.Int).SetBytes(sig[32:])
		return ecdsa.Verify(pub, sum[:], r, ss)
	case "EdDSA":
		pub, ok := key.(ed25519.PublicKey)
		if !ok {
			return false
		}
		return ed25519.Verify(pub, input, sig)
	}
	return false
}
