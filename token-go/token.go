package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
)

const maxTokenLen = 8192

var errToken = errors.New("token not genuine")

type grant struct {
	action string
	camera string
}

// parsedToken holds a token whose form, header and claims passed every rule
// that does not need the key.
type parsedToken struct {
	alg          string
	kid          string
	signingInput []byte
	signature    []byte
	sub          string
	grants       []grant
}

func isB64URLChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
}

// decodePart decodes base64url without padding, accepting only the one
// canonical spelling.
func decodePart(s string) ([]byte, bool) {
	for i := 0; i < len(s); i++ {
		if !isB64URLChar(s[i]) {
			return nil, false
		}
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, false
	}
	if base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, false
	}
	return b, true
}

func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if x >= 'A' && x <= 'Z' {
			x += 'a' - 'A'
		}
		if y >= 'A' && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// parseToken checks everything except the signature. now is the clock-file time.
func parseToken(token string, now int64, issuer, audience string) (*parsedToken, error) {
	if len(token) > maxTokenLen {
		return nil, errToken
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errToken
	}
	hb, ok := decodePart(parts[0])
	if !ok {
		return nil, errToken
	}
	pb, ok := decodePart(parts[1])
	if !ok {
		return nil, errToken
	}
	sig, ok := decodePart(parts[2])
	if !ok {
		return nil, errToken
	}

	hv, err := parseStrict(hb)
	if err != nil {
		return nil, errToken
	}
	h, ok := hv.(map[string]any)
	if !ok {
		return nil, errToken
	}
	pv, err := parseStrict(pb)
	if err != nil {
		return nil, errToken
	}
	p, ok := pv.(map[string]any)
	if !ok {
		return nil, errToken
	}

	// Header.
	alg, _ := h["alg"].(string)
	if alg != "RS256" && alg != "ES256" && alg != "EdDSA" {
		return nil, errToken
	}
	typ, ok := h["typ"].(string)
	if !ok || !asciiEqualFold(typ, "at+jwt") {
		return nil, errToken
	}
	kid, ok := h["kid"].(string)
	if !ok || kid == "" {
		return nil, errToken
	}
	if _, present := h["crit"]; present {
		return nil, errToken
	}

	// Claims.
	iss, ok := p["iss"].(string)
	if !ok || iss != issuer {
		return nil, errToken
	}
	if !audienceOK(p["aud"], audience) {
		return nil, errToken
	}
	sub, ok := p["sub"].(string)
	if !ok || sub == "" {
		return nil, errToken
	}

	expV, present := p["exp"]
	if !present {
		return nil, errToken
	}
	exp, ok := numberValue(expV)
	if !ok {
		return nil, errToken
	}
	iatV, present := p["iat"]
	if !present {
		return nil, errToken
	}
	iat, ok := numberValue(iatV)
	if !ok {
		return nil, errToken
	}
	n := float64(now)
	if nbfV, present := p["nbf"]; present {
		nbf, ok := numberValue(nbfV)
		if !ok {
			return nil, errToken
		}
		if n < nbf-30 {
			return nil, errToken
		}
	}
	if n >= exp+30 {
		return nil, errToken
	}
	if iat > n+30 {
		return nil, errToken
	}
	if exp-iat > 3600 {
		return nil, errToken
	}

	grants, ok := parseGrants(p["grants"])
	if !ok {
		return nil, errToken
	}

	return &parsedToken{
		alg:          alg,
		kid:          kid,
		signingInput: []byte(parts[0] + "." + parts[1]),
		signature:    sig,
		sub:          sub,
		grants:       grants,
	}, nil
}

func audienceOK(v any, audience string) bool {
	switch a := v.(type) {
	case string:
		return a == audience
	case []any:
		found := false
		for _, e := range a {
			s, ok := e.(string)
			if !ok {
				return false
			}
			if s == audience {
				found = true
			}
		}
		return found
	default:
		return false
	}
}

func parseGrants(v any) ([]grant, bool) {
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]grant, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok || len(m) != 2 {
			return nil, false
		}
		action, ok1 := m["action"].(string)
		camera, ok2 := m["camera"].(string)
		if !ok1 || !ok2 {
			return nil, false
		}
		out = append(out, grant{action: action, camera: camera})
	}
	return out, true
}

func (t *parsedToken) allows(action, camera string) bool {
	for _, g := range t.grants {
		if g.action == action && (g.camera == camera || g.camera == "*") {
			return true
		}
	}
	return false
}

// verifySignature checks the signature under a usable key of the right kind.
func verifySignature(ent *jwkEntry, t *parsedToken) bool {
	if ent == nil || ent.kind != t.alg {
		return false
	}
	switch t.alg {
	case "RS256":
		if ent.rsa == nil {
			return false
		}
		h := sha256.Sum256(t.signingInput)
		return rsa.VerifyPKCS1v15(ent.rsa, crypto.SHA256, h[:], t.signature) == nil
	case "ES256":
		if ent.ec == nil || len(t.signature) != 64 {
			return false
		}
		r := new(big.Int).SetBytes(t.signature[:32])
		s := new(big.Int).SetBytes(t.signature[32:])
		h := sha256.Sum256(t.signingInput)
		return ecdsa.Verify(ent.ec, h[:], r, s)
	case "EdDSA":
		if len(ent.ed) != ed25519.PublicKeySize || len(t.signature) != ed25519.SignatureSize {
			return false
		}
		return ed25519.Verify(ent.ed, t.signingInput, t.signature)
	}
	return false
}
