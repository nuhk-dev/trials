package main

import (
	"encoding/base64"
	"math"
	"strconv"
	"strings"
)

const maxTokenLen = 8192

type grant struct {
	action string
	camera string
}

type parsedToken struct {
	alg          string
	kid          string
	signingInput []byte
	sig          []byte
	sub          string
	grants       []grant
}

func b64Chars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// b64Canonical decodes unpadded base64url, accepting only its one canonical
// spelling (no other characters, unused bits zero).
func b64Canonical(s string) ([]byte, bool) {
	if !b64Chars(s) || len(s)%4 == 1 {
		return nil, false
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

func numVal(v any) (float64, bool) {
	n, ok := v.(jnum)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) || f < 0 {
		return 0, false
	}
	return f, true
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// parseToken checks everything about the token except the signature.
func parseToken(tok string, now int64, issuer, audience string) (*parsedToken, bool) {
	if len(tok) == 0 || len(tok) > maxTokenLen {
		return nil, false
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, false
	}
	hb, ok := b64Canonical(parts[0])
	if !ok {
		return nil, false
	}
	pb, ok := b64Canonical(parts[1])
	if !ok {
		return nil, false
	}
	sig, ok := b64Canonical(parts[2])
	if !ok || len(sig) == 0 {
		return nil, false
	}

	hv, err := parseStrictJSON(hb)
	if err != nil {
		return nil, false
	}
	hdr, ok := hv.(map[string]any)
	if !ok {
		return nil, false
	}
	alg, ok := hdr["alg"].(string)
	if !ok || (alg != "RS256" && alg != "ES256" && alg != "EdDSA") {
		return nil, false
	}
	typ, ok := hdr["typ"].(string)
	if !ok || asciiLower(typ) != "at+jwt" {
		return nil, false
	}
	kid, ok := hdr["kid"].(string)
	if !ok || kid == "" {
		return nil, false
	}
	if _, present := hdr["crit"]; present {
		return nil, false
	}

	pv, err := parseStrictJSON(pb)
	if err != nil {
		return nil, false
	}
	pl, ok := pv.(map[string]any)
	if !ok {
		return nil, false
	}
	iss, ok := pl["iss"].(string)
	if !ok || iss != issuer {
		return nil, false
	}
	audOK := false
	switch a := pl["aud"].(type) {
	case string:
		audOK = a == audience
	case []any:
		for _, x := range a {
			s, ok := x.(string)
			if !ok {
				return nil, false
			}
			if s == audience {
				audOK = true
			}
		}
	}
	if !audOK {
		return nil, false
	}
	sub, ok := pl["sub"].(string)
	if !ok || sub == "" {
		return nil, false
	}

	exp, ok := numVal(pl["exp"])
	if !ok {
		return nil, false
	}
	iat, ok := numVal(pl["iat"])
	if !ok {
		return nil, false
	}
	nowF := float64(now)
	if nowF >= exp+30 {
		return nil, false
	}
	if nbfRaw, present := pl["nbf"]; present {
		nbf, ok := numVal(nbfRaw)
		if !ok {
			return nil, false
		}
		if nowF < nbf-30 {
			return nil, false
		}
	}
	if iat > nowF+30 {
		return nil, false
	}
	if exp-iat > 3600 {
		return nil, false
	}

	ga, ok := pl["grants"].([]any)
	if !ok {
		return nil, false
	}
	grants := make([]grant, 0, len(ga))
	for _, g := range ga {
		gm, ok := g.(map[string]any)
		if !ok || len(gm) != 2 {
			return nil, false
		}
		act, ok1 := gm["action"].(string)
		cam, ok2 := gm["camera"].(string)
		if !ok1 || !ok2 {
			return nil, false
		}
		grants = append(grants, grant{action: act, camera: cam})
	}

	return &parsedToken{
		alg:          alg,
		kid:          kid,
		signingInput: []byte(parts[0] + "." + parts[1]),
		sig:          sig,
		sub:          sub,
		grants:       grants,
	}, true
}

func allowed(grants []grant, action, camera string) bool {
	for _, g := range grants {
		if g.action == action && (g.camera == camera || g.camera == "*") {
			return true
		}
	}
	return false
}
