package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwk"
)

// jwkJSON builds one JWK object as JSON. ec/rsa/okp carry the public parts.
type jwkEntry map[string]any

func jwkEC(kid, crv string, pub *ecdsa.PublicKey, size int) jwkEntry {
	return jwkEntry{"kty": "EC", "crv": crv, "kid": kid,
		"x": b64Int(pub.X, size), "y": b64Int(pub.Y, size)}
}

func jwkRSA(kid string, pub *rsa.PublicKey) jwkEntry {
	return jwkEntry{"kty": "RSA", "kid": kid,
		"n": b64b(pub.N.Bytes()), "e": b64b(big.NewInt(int64(pub.E)).Bytes())}
}

func jwkOKP(kid, crv string, pub ed25519.PublicKey) jwkEntry {
	return jwkEntry{"kty": "OKP", "crv": crv, "kid": kid, "x": b64b(pub)}
}

func b64Int(v *big.Int, size int) string {
	b := make([]byte, size)
	v.FillBytes(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func jwksSet(entries ...any) []byte {
	parts := make([]string, 0, len(entries))
	for _, e := range entries {
		b, err := json.Marshal(e)
		if err != nil {
			panic(err)
		}
		parts = append(parts, string(b))
	}
	return []byte(`{"keys":[` + strings.Join(parts, ",") + `]}`)
}

func genRSA(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func genEC(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// signHS256 makes a full HS256 JWS, as a standard client signing with an
// oct key would.
func signHS256(kid, secret, payload string) string {
	h := b64s(fmt.Sprintf(`{"alg":"HS256","typ":"at+jwt","kid":%q}`, kid))
	in := h + "." + b64s(payload)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(in))
	return in + "." + b64b(mac.Sum(nil))
}

// TestKeyRulesMixedSet reproduces the key-rules scenario: the key server is
// switched to a set mixing good and bad entries. Bad entries are skipped
// individually; good ones — including a brand-new key beside the bad ones —
// keep working, and every bad rule yields 401.
func TestKeyRulesMixedSet(t *testing.T) {
	f := newFixture(t)

	e := genEC(t, elliptic.P256())    // good P-256, kid "e"
	dPub, dPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := genRSA(t, 2048)              // RSA-2048, kid "r", alg RS256 use sig
	fresh := genEC(t, elliptic.P256()) // brand-new P-256, kid "fresh"

	weak := genRSA(t, 1024)
	p384 := genEC(t, elliptic.P384())
	algo := genRSA(t, 2048) // kid "algo", states alg RS512
	encK := genEC(t, elliptic.P256())
	dup1 := genEC(t, elliptic.P256())
	dup2 := genEC(t, elliptic.P256())
	usebad := genEC(t, elliptic.P256())
	okK := genRSA(t, 2048) // kid "ok", numeric n
	wcrv := genEC(t, elliptic.P256())

	// "pt": a P-256 point that is not on the curve.
	ptX, ptY := e.PublicKey.X, e.PublicKey.Y
	offY := new(big.Int).Add(ptY, big.NewInt(1))
	if offY.Cmp(elliptic.P256().Params().P) == 0 {
		offY = new(big.Int).Add(ptY, big.NewInt(2))
	}

	enc := func(e jwkEntry) any { return e }

	good := jwkEC("e", "P-256", &e.PublicKey, 32)
	f.ks.publishRaw(http.StatusOK, jwksSet(good))
	if !f.store.fetch() {
		t.Fatal("baseline fetch failed")
	}

	mixed := jwksSet(
		enc(good),
		jwkRSA("weak", &weak.PublicKey),
		jwkEC("p384", "P-384", &p384.PublicKey, 48),
		func() any { m := jwkRSA("algo", &algo.PublicKey); m["alg"] = "RS512"; return m }(),
		func() any { m := jwkEC("enc", "P-256", &encK.PublicKey, 32); m["use"] = "enc"; return m }(),
		jwkEC("dup", "P-256", &dup1.PublicKey, 32),
		jwkEC("dup", "P-256", &dup2.PublicKey, 32),
		func() any { m := jwkRSA("r", &r.PublicKey); m["alg"] = "RS256"; m["use"] = "sig"; return m }(),
		jwkEntry{"kty": "oct", "kid": "oct", "k": b64s("s3cr3t-s3cr3t-s3cr3t")},
		jwkEntry{"kty": "EC", "crv": "P-256", "kid": "pt",
			"x": b64Int(ptX, 32), "y": b64Int(offY, 32)},
		jwkEntry{"kty": "EC", "crv": "P-256", "kid": "half",
			"x": b64Int(e.PublicKey.X, 32)},
		"junk",
		jwkEntry{},
		nil,
		jwkEntry{"kid": "e2"},
		func() any { m := jwkRSA("ok", &okK.PublicKey); m["n"] = json.Number("12345"); return m }(),
		func() any { m := jwkOKP("d", "Ed25519", dPub); m["alg"] = "EdDSA"; return m }(),
		jwkEC("fresh", "P-256", &fresh.PublicKey, 32),
		jwkEC("wcrv", "P-384", &wcrv.PublicKey, 32), // P-256 point, P-384 label
		jwkOKP("x25519", "X25519", dPub),
		func() any { m := jwkEC("usebad", "P-256", &usebad.PublicKey, 32); m["use"] = json.Number("1"); return m }(),
	)
	f.ks.publishRaw(http.StatusOK, mixed)
	if !f.store.fetch() {
		t.Fatal("mixed set: fetch reported failure; bad entries must be skipped individually")
	}

	ecTok := func(kid string, priv *ecdsa.PrivateKey) string {
		kf := &keyFixture{alg: "ES256", priv: priv}
		h := fmt.Sprintf(`{"alg":"ES256","typ":"at+jwt","kid":%q}`, kid)
		return f.tokenHeader(kf, h, f.basePayload())
	}
	rsaTok := func(kid string, priv *rsa.PrivateKey) string {
		kf := &keyFixture{alg: "RS256", priv: priv}
		h := fmt.Sprintf(`{"alg":"RS256","typ":"at+jwt","kid":%q}`, kid)
		return f.tokenHeader(kf, h, f.basePayload())
	}
	edTok := func(kid, alg, crv string) string {
		kf := &keyFixture{alg: "EdDSA", priv: dPriv}
		h := fmt.Sprintf(`{"alg":%q,"typ":"at+jwt","kid":%q}`, alg, kid)
		return f.tokenHeader(kf, h, f.basePayload())
	}

	payload := f.basePayload()
	cases := []struct {
		name  string
		token string
		want  int
	}{
		{"good P-256 (e)", ecTok("e", e), http.StatusOK},
		{"good RSA-2048 (r)", rsaTok("r", r), http.StatusOK},
		{"good Ed25519 (d)", edTok("d", "EdDSA", "Ed25519"), http.StatusOK},
		{"new key beside bad ones (fresh)", ecTok("fresh", fresh), http.StatusOK},
		{"RSA 1024 (weak)", rsaTok("weak", weak), http.StatusUnauthorized},
		{"P-384 under ES256", ecTok("p384", e), http.StatusUnauthorized},
		{"ES384 header", f.tokenHeader(&keyFixture{alg: "ES256", priv: e},
			`{"alg":"ES384","typ":"at+jwt","kid":"p384"}`, payload), http.StatusUnauthorized},
		{"RS256 under RS512-labelled key", rsaTok("algo", algo), http.StatusUnauthorized},
		{"use enc", ecTok("enc", encK), http.StatusUnauthorized},
		{"use 1 (numeric)", ecTok("usebad", usebad), http.StatusUnauthorized},
		{"duplicated kid, first key", ecTok("dup", dup1), http.StatusUnauthorized},
		{"duplicated kid, second key", ecTok("dup", dup2), http.StatusUnauthorized},
		{"HS256 with oct secret", signHS256("oct", "s3cr3t-s3cr3t-s3cr3t", payload), http.StatusUnauthorized},
		{"point not on curve", ecTok("pt", e), http.StatusUnauthorized},
		{"missing y", ecTok("half", e), http.StatusUnauthorized},
		{"wrong crv label", ecTok("wcrv", wcrv), http.StatusUnauthorized},
		{"Ed25519 key labelled X25519", edTok("x25519", "EdDSA", "X25519"), http.StatusUnauthorized},
		{"numeric n", rsaTok("ok", okK), http.StatusUnauthorized},
		{"kid e2 (no kty entry)", ecTok("e2", e), http.StatusUnauthorized},
	}
	for _, c := range cases {
		body := fmt.Sprintf(`{"token":%q,"action":"view","camera":"cam1"}`, c.token)
		if got := f.do(body).Code; got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

// TestParseJWKSetSkipsBadEntries checks the parser contract directly.
func TestParseJWKSetSkipsBadEntries(t *testing.T) {
	e := genEC(t, elliptic.P256())
	data := jwksSet(
		"junk", nil, jwkEntry{}, jwkEntry{"kid": "e2"},
		jwkEC("e", "P-256", &e.PublicKey, 32),
		jwkEntry{"kty": "EC", "crv": "P-256", "kid": "badn"},
	)
	keys, ok := parseJWKSet(data)
	if !ok {
		t.Fatal("mixed set rejected; bad entries must be skipped individually")
	}
	if len(keys) != 1 || keys[0].kid != "e" {
		t.Fatalf("kept %d keys, want only kid e", len(keys))
	}
	// A body that is not valid UTF-8 is not a valid key set: the whole
	// document fails, it is not the "skip one entry" case.
	notUTF8 := strings.Replace(string(data), `"kid":"e"`, "\"kid\":\"\xffe\"", 1)
	if _, ok := parseJWKSet([]byte(notUTF8)); ok {
		t.Fatal("set with an invalid UTF-8 byte accepted")
	}
}

// TestSerializeKeysSanity keeps the test-side jwk.Set usage honest with the
// pinned jwx version.
func TestSerializeKeysSanity(t *testing.T) {
	f := newFixture(t)
	data := serializeKeys(f.ecKey, f.rsaKey, f.edKey)
	set, err := jwk.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if set.Len() != 3 {
		t.Fatalf("serialized set has %d keys, want 3", set.Len())
	}
}
