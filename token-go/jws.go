package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math"
	"math/big"
	"strconv"
	"strings"
)

const maxTokenLen = 8192

type grant struct {
	action string
	camera string
}

func (s *server) check(token, action, camera string, nowSec int64) (int, string) {
	if len(token) > maxTokenLen {
		return 401, ""
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return 401, ""
	}

	headerBytes, ok := decodeB64URL(parts[0])
	if !ok {
		return 401, ""
	}
	payloadBytes, ok := decodeB64URL(parts[1])
	if !ok {
		return 401, ""
	}
	sig, ok := decodeB64URL(parts[2])
	if !ok {
		return 401, ""
	}

	headerValue, err := parseJSON(headerBytes)
	if err != nil {
		return 401, ""
	}
	header, ok := headerValue.(map[string]any)
	if !ok {
		return 401, ""
	}
	payloadValue, err := parseJSON(payloadBytes)
	if err != nil {
		return 401, ""
	}
	payload, ok := payloadValue.(map[string]any)
	if !ok {
		return 401, ""
	}

	alg, ok := header["alg"].(string)
	if !ok {
		return 401, ""
	}
	switch alg {
	case "RS256", "ES256", "EdDSA":
	default:
		return 401, ""
	}
	typ, ok := header["typ"].(string)
	if !ok || !strings.EqualFold(typ, "at+jwt") {
		return 401, ""
	}
	kid, ok := header["kid"].(string)
	if !ok || kid == "" {
		return 401, ""
	}
	if _, exists := header["crit"]; exists {
		return 401, ""
	}

	recs, known := s.keys.lookup(kid)
	if !known {
		s.keys.requestFetch(kid)
		if !s.keys.fresh() {
			return 503, ""
		}
		recs, known = s.keys.lookup(kid)
		if !known {
			return 401, ""
		}
	}
	if len(recs) != 1 {
		return 401, ""
	}

	key, ok := keyForAlg(recs[0], alg)
	if !ok {
		return 401, ""
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if !verifySignature(alg, key, signingInput, sig) {
		return 401, ""
	}

	iss, ok := payload["iss"].(string)
	if !ok || iss != s.cfg.issuer {
		return 401, ""
	}
	if !audienceOK(payload["aud"], s.cfg.audience) {
		return 401, ""
	}
	sub, ok := payload["sub"].(string)
	if !ok || sub == "" {
		return 401, ""
	}

	exp, ok := numberClaim(payload, "exp")
	if !ok {
		return 401, ""
	}
	iat, ok := numberClaim(payload, "iat")
	if !ok {
		return 401, ""
	}
	nbf, hasNbf, ok := optionalNumberClaim(payload, "nbf")
	if !ok {
		return 401, ""
	}
	if exp < 0 || iat < 0 || (hasNbf && nbf < 0) {
		return 401, ""
	}

	now := float64(nowSec)
	if now >= exp+30 {
		return 401, ""
	}
	if hasNbf && now < nbf-30 {
		return 401, ""
	}
	if iat > now+30 {
		return 401, ""
	}
	if exp > iat+3600 {
		return 401, ""
	}

	grants, ok := grantsOK(payload["grants"])
	if !ok {
		return 401, ""
	}
	matched := false
	for _, g := range grants {
		if g.action == action && (g.camera == camera || g.camera == "*") {
			matched = true
			break
		}
	}
	if !matched {
		return 403, ""
	}
	return 200, sub
}

func decodeB64URL(s string) ([]byte, bool) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return nil, false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, false
	}
	return b, true
}

func verifySignature(alg string, key any, signingInput, sig []byte) bool {
	switch alg {
	case "RS256":
		pub, ok := key.(*rsa.PublicKey)
		if !ok || len(sig) != pub.Size() {
			return false
		}
		h := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig) == nil

	case "ES256":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return false
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		h := sha256.Sum256(signingInput)
		return ecdsa.Verify(pub, h[:], r, s)

	case "EdDSA":
		pub, ok := key.(ed25519.PublicKey)
		if !ok || len(sig) != ed25519.SignatureSize {
			return false
		}
		return ed25519.Verify(pub, signingInput, sig)
	}
	return false
}

func audienceOK(v any, want string) bool {
	switch aud := v.(type) {
	case string:
		return aud == want
	case []any:
		found := false
		for _, item := range aud {
			s, ok := item.(string)
			if !ok {
				return false
			}
			if s == want {
				found = true
			}
		}
		return found
	default:
		return false
	}
}

func numberClaim(m map[string]any, name string) (float64, bool) {
	v, ok := m[name]
	if !ok {
		return 0, false
	}
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

func optionalNumberClaim(m map[string]any, name string) (value float64, present bool, ok bool) {
	if _, exists := m[name]; !exists {
		return 0, false, true
	}
	f, ok := numberClaim(m, name)
	if !ok {
		return 0, true, false
	}
	return f, true, true
}

func grantsOK(v any) ([]grant, bool) {
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]grant, 0, len(arr))
	for _, item := range arr {
		obj, ok := item.(map[string]any)
		if !ok || len(obj) != 2 {
			return nil, false
		}
		action, actionOK := obj["action"].(string)
		camera, cameraOK := obj["camera"].(string)
		if !actionOK || !cameraOK {
			return nil, false
		}
		out = append(out, grant{action: action, camera: camera})
	}
	return out, true
}
