package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
)

const maxTokenBytes = 8192

// parseJWS splits and decodes a compact JWS. Every part must use the one
// canonical unpadded base64url spelling, and header and payload must be
// duplicate-free UTF-8 JSON objects.
func parseJWS(token string) (header, payload []byte, signingInput string, sig []byte, ok bool) {
	if len(token) > maxTokenBytes {
		return nil, nil, "", nil, false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, nil, "", nil, false
	}

	header, ok = decodeBase64URL(parts[0])
	if !ok {
		return nil, nil, "", nil, false
	}
	payload, ok = decodeBase64URL(parts[1])
	if !ok {
		return nil, nil, "", nil, false
	}
	sig, ok = decodeBase64URL(parts[2])
	if !ok {
		return nil, nil, "", nil, false
	}
	if !validJSONObject(header) || !validJSONObject(payload) {
		return nil, nil, "", nil, false
	}
	return header, payload, parts[0] + "." + parts[1], sig, true
}

func isBase64URLByte(c byte) bool {
	return c >= 'A' && c <= 'Z' ||
		c >= 'a' && c <= 'z' ||
		c >= '0' && c <= '9' ||
		c == '-' || c == '_'
}

func decodeBase64URL(s string) ([]byte, bool) {
	for i := 0; i < len(s); i++ {
		if !isBase64URLByte(s[i]) {
			return nil, false
		}
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, false
	}
	return b, true
}

func parseJWSHeader(header []byte) (alg, kid string, ok bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(header, &fields); err != nil {
		return "", "", false
	}
	if _, present := fields["crit"]; present {
		return "", "", false
	}

	alg, ok = jsonString(fields["alg"])
	if !ok {
		return "", "", false
	}
	switch alg {
	case "RS256", "ES256", "EdDSA":
	default:
		return "", "", false
	}

	typ, ok := jsonString(fields["typ"])
	if !ok || !strings.EqualFold(typ, "at+jwt") {
		return "", "", false
	}

	kid, ok = jsonString(fields["kid"])
	if !ok || kid == "" {
		return "", "", false
	}
	return alg, kid, true
}

func verifySignature(alg string, key *parsedJWK, signingInput string, sig []byte) bool {
	switch alg {
	case "RS256":
		if key == nil || key.rsaKey == nil {
			return false
		}
		digest := sha256.Sum256([]byte(signingInput))
		return rsa.VerifyPKCS1v15(key.rsaKey, crypto.SHA256, digest[:], sig) == nil
	case "ES256":
		if key == nil || key.ecKey == nil || len(sig) != 64 {
			return false
		}
		digest := sha256.Sum256([]byte(signingInput))
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		return ecdsa.Verify(key.ecKey, digest[:], r, s)
	case "EdDSA":
		if key == nil || key.edKey == nil {
			return false
		}
		return ed25519.Verify(key.edKey, []byte(signingInput), sig)
	default:
		return false
	}
}

type grant struct {
	action string
	camera string
}

func validatePayload(payload []byte, issuer, audience string, now int64) (string, []grant, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return "", nil, false
	}

	iss, ok := jsonString(fields["iss"])
	if !ok || iss != issuer {
		return "", nil, false
	}

	audRaw, present := fields["aud"]
	if !present || !audienceMatches(audRaw, audience) {
		return "", nil, false
	}

	sub, ok := jsonString(fields["sub"])
	if !ok || sub == "" {
		return "", nil, false
	}

	exp, ok := numericClaim(fields, "exp")
	if !ok {
		return "", nil, false
	}
	iat, ok := numericClaim(fields, "iat")
	if !ok {
		return "", nil, false
	}
	if exp < 0 || iat < 0 {
		return "", nil, false
	}

	nowF := float64(now)
	if nowF >= exp+30 {
		return "", nil, false
	}
	if iat > nowF+30 {
		return "", nil, false
	}
	if exp > iat+3600 {
		return "", nil, false
	}

	if nbfRaw, present := fields["nbf"]; present {
		nbf, ok := jsonNumber(nbfRaw)
		if !ok || nbf < 0 {
			return "", nil, false
		}
		if nowF < nbf-30 {
			return "", nil, false
		}
	}

	grants, ok := parseGrants(fields["grants"])
	if !ok {
		return "", nil, false
	}
	return sub, grants, true
}

func numericClaim(fields map[string]json.RawMessage, name string) (float64, bool) {
	raw, present := fields[name]
	if !present {
		return 0, false
	}
	return jsonNumber(raw)
}

func audienceMatches(raw json.RawMessage, want string) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	if trimmed[0] == '"' {
		s, ok := jsonString(trimmed)
		return ok && s == want
	}
	if trimmed[0] != '[' {
		return false
	}
	var items []json.RawMessage
	if err := json.Unmarshal(trimmed, &items); err != nil {
		return false
	}
	found := false
	for _, item := range items {
		s, ok := jsonString(item)
		if !ok {
			return false
		}
		if s == want {
			found = true
		}
	}
	return found
}

func parseGrants(raw json.RawMessage) ([]grant, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, false
	}
	var items []json.RawMessage
	if err := json.Unmarshal(trimmed, &items); err != nil {
		return nil, false
	}

	grants := make([]grant, 0, len(items))
	for _, item := range items {
		obj := bytes.TrimSpace(item)
		if len(obj) == 0 || obj[0] != '{' {
			return nil, false
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(obj, &fields); err != nil {
			return nil, false
		}
		if len(fields) != 2 {
			return nil, false
		}
		actionRaw, hasAction := fields["action"]
		cameraRaw, hasCamera := fields["camera"]
		if !hasAction || !hasCamera {
			return nil, false
		}
		action, ok := jsonString(actionRaw)
		if !ok {
			return nil, false
		}
		camera, ok := jsonString(cameraRaw)
		if !ok {
			return nil, false
		}
		grants = append(grants, grant{action: action, camera: camera})
	}
	return grants, true
}

func granted(grants []grant, action, camera string) bool {
	for _, g := range grants {
		if g.action == action && (g.camera == camera || g.camera == "*") {
			return true
		}
	}
	return false
}
