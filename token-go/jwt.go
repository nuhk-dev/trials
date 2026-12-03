package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"math"
	"net/http"
	"strconv"
	"strings"
)

const (
	maxTokenLen = 8192
	leeway      = 30.0
	maxLifetime = 3600.0
)

type grant struct {
	action string
	camera string
}

func isB64URLChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
}

// decodeSegment accepts only canonical unpadded base64url.
func decodeSegment(s string) ([]byte, bool) {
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

func asciiLower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func asciiEqualFold(a, lowerB string) bool {
	if len(a) != len(lowerB) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if asciiLower(a[i]) != lowerB[i] {
			return false
		}
	}
	return true
}

func numClaim(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
		return 0, false
	}
	return f, true
}

func audOK(v any, audience string) bool {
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
	}
	return false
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
		act, ok := m["action"].(string)
		if !ok {
			return nil, false
		}
		cam, ok := m["camera"].(string)
		if !ok {
			return nil, false
		}
		out = append(out, grant{action: act, camera: cam})
	}
	return out, true
}

// check returns the HTTP status (200, 401 or 403) and, for 200, the subject.
func (a *app) check(ctx context.Context, ks *keySet, tok, action, camera string, now int64) (int, string) {
	const no = http.StatusUnauthorized
	if len(tok) == 0 || len(tok) > maxTokenLen {
		return no, ""
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return no, ""
	}
	hb, ok := decodeSegment(parts[0])
	if !ok {
		return no, ""
	}
	pb, ok := decodeSegment(parts[1])
	if !ok {
		return no, ""
	}
	sig, ok := decodeSegment(parts[2])
	if !ok {
		return no, ""
	}

	hv, err := parseStrict(hb)
	if err != nil {
		return no, ""
	}
	header, ok := hv.(map[string]any)
	if !ok {
		return no, ""
	}
	alg, ok := header["alg"].(string)
	if !ok || (alg != "RS256" && alg != "ES256" && alg != "EdDSA") {
		return no, ""
	}
	typ, ok := header["typ"].(string)
	if !ok || !asciiEqualFold(typ, "at+jwt") {
		return no, ""
	}
	kid, ok := header["kid"].(string)
	if !ok || kid == "" {
		return no, ""
	}
	if _, has := header["crit"]; has {
		return no, ""
	}

	pv, err := parseStrict(pb)
	if err != nil {
		return no, ""
	}
	claims, ok := pv.(map[string]any)
	if !ok {
		return no, ""
	}
	iss, ok := claims["iss"].(string)
	if !ok || iss != a.issuer {
		return no, ""
	}
	if !audOK(claims["aud"], a.audience) {
		return no, ""
	}
	sub, ok := claims["sub"].(string)
	if !ok || sub == "" {
		return no, ""
	}
	exp, ok := numClaim(claims["exp"])
	if !ok {
		return no, ""
	}
	iat, ok := numClaim(claims["iat"])
	if !ok {
		return no, ""
	}
	nowf := float64(now)
	if nowf >= exp+leeway {
		return no, ""
	}
	if nbfv, has := claims["nbf"]; has {
		nbf, ok := numClaim(nbfv)
		if !ok || nowf < nbf-leeway {
			return no, ""
		}
	}
	if iat > nowf+leeway {
		return no, ""
	}
	if exp-iat > maxLifetime {
		return no, ""
	}
	grants, ok := parseGrants(claims["grants"])
	if !ok {
		return no, ""
	}

	key, known := ks.keys[kid]
	if !known {
		a.store.waitFetch(ctx)
		cur := a.store.current()
		if cur == nil {
			return no, ""
		}
		key, known = cur.keys[kid]
		if !known {
			return no, ""
		}
	}
	if key == nil {
		return no, ""
	}
	input := []byte(tok[:len(parts[0])+1+len(parts[1])])
	if !key.verify(alg, input, sig) {
		return no, ""
	}

	for _, g := range grants {
		if g.action == action && (g.camera == camera || g.camera == "*") {
			return http.StatusOK, sub
		}
	}
	return http.StatusForbidden, ""
}
