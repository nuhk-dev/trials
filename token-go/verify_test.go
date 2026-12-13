package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// buildPayload builds a payload with sane defaults for the fixture clock,
// overriding raw JSON values and omitting claims.
func (f *fixture) payload(over map[string]string, omit ...string) string {
	def := map[string]string{
		"iss":    fmt.Sprintf("%q", testIssuer),
		"aud":    fmt.Sprintf("%q", testAudience),
		"sub":    `"u"`,
		"iat":    fmt.Sprint(f.now - 60),
		"exp":    fmt.Sprint(f.now + 600),
		"grants": `[{"action":"view","camera":"cam1"}]`,
	}
	for _, k := range omit {
		delete(def, k)
	}
	for k, v := range over {
		def[k] = v
	}
	return joinJSON(def)
}

func joinJSON(m map[string]string) string {
	pairs := make([]string, 0, len(m))
	for k, v := range m {
		pairs = append(pairs, `"`+k+`":`+v)
	}
	return "{" + strings.Join(pairs, ",") + "}"
}

func TestValidAllAlgs(t *testing.T) {
	f := newFixture(t)
	for _, k := range []*keyFixture{f.rsaKey, f.ecKey, f.edKey} {
		if got := f.checkValid(k); got != http.StatusOK {
			t.Fatalf("alg %s: got %d, want 200", k.alg, got)
		}
	}
	tok := f.token(f.ecKey, f.basePayload())
	rec := f.do(fmt.Sprintf(`{"token":%q,"action":"view","camera":"cam1"}`, tok))
	var out map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("body %q: %v", rec.Body.String(), err)
	}
	if out["sub"] != "user-1" {
		t.Fatalf("sub = %q, want user-1", out["sub"])
	}
}

func TestGrantMatching(t *testing.T) {
	f := newFixture(t)
	p := f.payload(map[string]string{
		"grants": `[{"action":"view","camera":"*"},{"action":"other","camera":"cam2"}]`,
	})
	if got := f.checkToken(f.ecKey, p, "view", "any-cam"); got != http.StatusOK {
		t.Fatalf("star camera grant: got %d, want 200", got)
	}
	if got := f.checkToken(f.ecKey, p, "other", "cam2"); got != http.StatusOK {
		t.Fatalf("second grant: got %d, want 200", got)
	}
	// The view/"*" grant matches any camera, including cam2.
	if got := f.checkToken(f.ecKey, p, "view", "cam2"); got != http.StatusOK {
		t.Fatalf("star camera covers cam2: got %d, want 200", got)
	}
	if got := f.checkToken(f.ecKey, p, "other", "cam3"); got != http.StatusForbidden {
		t.Fatalf("no matching camera: got %d, want 403", got)
	}
	if got := f.checkToken(f.ecKey, p, "edit", "cam2"); got != http.StatusForbidden {
		t.Fatalf("no matching action: got %d, want 403", got)
	}
	if got := f.checkToken(f.ecKey, p, "view", "*"); got != http.StatusOK {
		t.Fatalf("requested camera star: got %d, want 200", got)
	}
}

func TestGrantShape(t *testing.T) {
	f := newFixture(t)
	cases := map[string]map[string]string{
		"not array":        {"grants": `"x"`},
		"extra key":        {"grants": `[{"action":"view","camera":"cam1","x":1}]`},
		"missing key":      {"grants": `[{"action":"view"}]`},
		"non-string value": {"grants": `[{"action":1,"camera":"cam1"}]`},
		"element not obj":  {"grants": `["x"]`},
		"empty string keys": {"grants": `[{"action":"","camera":"cam1"}]`},
	}
	// The empty-string grant is shape-valid; it only fails to match cam1.
	if got := f.checkToken(f.ecKey, f.payload(cases["empty string keys"]), "view", "cam1"); got != http.StatusForbidden {
		t.Fatalf("empty action grant: got %d, want 403", got)
	}
	delete(cases, "empty string keys")
	for name, over := range cases {
		if got := f.checkToken(f.ecKey, f.payload(over), "view", "cam1"); got != http.StatusUnauthorized {
			t.Fatalf("grants %s: got %d, want 401", name, got)
		}
	}
	// grants absent
	if got := f.checkToken(f.ecKey, f.payload(nil, "grants"), "view", "cam1"); got != http.StatusUnauthorized {
		t.Fatalf("grants absent: got %d, want 401", got)
	}
	// empty grants array is valid shape
	if got := f.checkToken(f.ecKey, f.payload(map[string]string{"grants": `[]`}), "view", "cam1"); got != http.StatusForbidden {
		t.Fatalf("empty grants: got %d, want 403", got)
	}
}

func TestHeaderRules(t *testing.T) {
	f := newFixture(t)
	p := f.basePayload()
	withRSA := func(fields string) string {
		return `{"alg":"RS256","typ":"at+jwt","kid":"kid-rsa"` + fields + `}`
	}
	cases := []struct{ name, header string; want int }{
		{"typ uppercase", `{"alg":"RS256","typ":"AT+JWT","kid":"kid-rsa"}`, http.StatusOK},
		{"typ mixed case", `{"alg":"RS256","typ":"At+Jwt","kid":"kid-rsa"}`, http.StatusOK},
		{"typ wrong", `{"alg":"RS256","typ":"at+jwt ","kid":"kid-rsa"}`, http.StatusUnauthorized},
		{"typ number", `{"alg":"RS256","typ":7,"kid":"kid-rsa"}`, http.StatusUnauthorized},
		{"typ missing", `{"alg":"RS256","kid":"kid-rsa"}`, http.StatusUnauthorized},
		{"alg none", `{"alg":"none","typ":"at+jwt","kid":"kid-rsa"}`, http.StatusUnauthorized},
		{"alg RS512", `{"alg":"RS512","typ":"at+jwt","kid":"kid-rsa"}`, http.StatusUnauthorized},
		{"alg not string", `{"alg":256,"typ":"at+jwt","kid":"kid-rsa"}`, http.StatusUnauthorized},
		{"alg missing", `{"typ":"at+jwt","kid":"kid-rsa"}`, http.StatusUnauthorized},
		{"kid empty", withRSA(`,"kid":""`), http.StatusUnauthorized},
		{"kid not string", withRSA(`,"kid":5`), http.StatusUnauthorized},
		{"kid missing", `{"alg":"RS256","typ":"at+jwt"}`, http.StatusUnauthorized},
		{"crit array", withRSA(`,"crit":["x"],"x":true`), http.StatusUnauthorized},
		{"crit null", withRSA(`,"crit":null`), http.StatusUnauthorized},
		{"jku ignored", withRSA(`,"jku":"http://127.0.0.1:9/x"`), http.StatusOK},
		{"jwk ignored", withRSA(`,"jwk":{"kty":"oct","k":"xxx"}`), http.StatusOK},
		{"x5c ignored", withRSA(`,"x5c":["AAA"]`), http.StatusOK},
		{"x5u ignored", withRSA(`,"x5u":"http://127.0.0.1:9/x"`), http.StatusOK},
		{"header not object", `["a"]`, http.StatusUnauthorized},
		{"header not JSON", `not json`, http.StatusUnauthorized},
	}
	for _, c := range cases {
		got := f.checkResult(f.tokenHeader(f.rsaKey, c.header, p))
		if got != c.want {
			t.Fatalf("header %s: got %d, want %d", c.name, got, c.want)
		}
	}
}

// checkResult posts an existing token with the valid action/camera.
func (f *fixture) checkResult(tok string) int {
	return f.do(fmt.Sprintf(`{"token":%q,"action":"view","camera":"cam1"}`, tok)).Code
}

func TestCanonicalBase64(t *testing.T) {
	if _, ok := decodeB64Canonical(""); !ok {
		t.Fatal("empty should decode")
	}
	for _, s := range []string{"e30", "AA", "aGVsbG8", "AAAA"} {
		if _, ok := decodeB64Canonical(s); !ok {
			t.Fatalf("canonical %q rejected", s)
		}
	}
	for _, s := range []string{"e31", "AB", "e30=", "a+", "b/c", "A", "e30\n", "e-3 0"} {
		if _, ok := decodeB64Canonical(s); ok {
			t.Fatalf("non-canonical %q accepted", s)
		}
	}
}

func TestCanonicalTokenRejected(t *testing.T) {
	f := newFixture(t)
	p := f.basePayload() + " " // payload length 2 mod 3 -> tail has unused bits
	tok := f.token(f.ecKey, p)
	segs := strings.Split(tok, ".")
	if len(segs[1])%4 == 0 {
		t.Fatalf("payload segment %q has no trailing bits to corrupt", segs[1])
	}
	last := segs[1][len(segs[1])-1]
	bad := segs[1][:len(segs[1])-1] + string(last+1)
	if _, ok := decodeB64Canonical(bad); ok {
		t.Fatalf("corrupted tail %q considered canonical", bad)
	}
	if got := f.checkResult(segs[0] + "." + bad + "." + segs[2]); got != http.StatusUnauthorized {
		t.Fatalf("non-canonical payload: got %d, want 401", got)
	}
	// Padded spelling of the same payload.
	padded := base64.StdEncoding.EncodeToString([]byte(p))
	if got := f.checkResult(segs[0] + "." + padded + "." + segs[2]); got != http.StatusUnauthorized {
		t.Fatalf("padded payload: got %d, want 401", got)
	}
	if got := f.checkResult(tok); got != http.StatusOK {
		t.Fatalf("valid padded-payload token: got %d, want 200", got)
	}
}

func TestDuplicateNames(t *testing.T) {
	f := newFixture(t)
	hDup := `{"alg":"RS256","typ":"at+jwt","kid":"kid-rsa","kid":"x"}`
	if got := f.checkResult(f.tokenHeader(f.rsaKey, hDup, f.basePayload())); got != http.StatusUnauthorized {
		t.Fatalf("header duplicate name: got %d, want 401", got)
	}
	p := f.payload(map[string]string{"x": `{"a":1,"a":2}`})
	if got := f.checkToken(f.ecKey, p, "view", "cam1"); got != http.StatusUnauthorized {
		t.Fatalf("payload nested duplicate: got %d, want 401", got)
	}
	p = f.payload(map[string]string{"grants": `[{"action":"view","camera":"cam1","camera":"x"}]`})
	if got := f.checkToken(f.ecKey, p, "view", "cam1"); got != http.StatusUnauthorized {
		t.Fatalf("grant duplicate name: got %d, want 401", got)
	}
}

func TestJSONStrictParse(t *testing.T) {
	if _, err := parseJSONStrict([]byte(`{"a":{"b":1,"b":2}}`)); err == nil {
		t.Fatal("nested duplicate accepted")
	}
	if _, err := parseJSONStrict([]byte(`{"a":1} {"b":2}`)); err == nil {
		t.Fatal("trailing value accepted")
	}
	if _, err := parseJSONStrict([]byte(`[1,2`)); err == nil {
		t.Fatal("unterminated array accepted")
	}
	if _, err := parseJSONStrict([]byte(`{}`)); err != nil {
		t.Fatalf("empty object rejected: %v", err)
	}
	v, err := parseJSONStrict([]byte(`{"n":1e2}`))
	if err != nil {
		t.Fatal(err)
	}
	if v.(map[string]any)["n"] != json.Number("1e2") {
		t.Fatalf("number kept as %T", v.(map[string]any)["n"])
	}
	if _, err := parseJSONStrict([]byte(`{"a":NaN}`)); err == nil {
		t.Fatal("NaN accepted")
	}
}

func TestClaimRules(t *testing.T) {
	f := newFixture(t)
	// Extra claims are fine.
	if got := f.checkToken(f.ecKey, f.payload(map[string]string{"jti": `"x"`, "azp": `"y"`}), "view", "cam1"); got != http.StatusOK {
		t.Fatalf("extra claims: got %d, want 200", got)
	}
	cases := []struct{ name string; over map[string]string; omit []string }{
		{"iss mismatch", map[string]string{"iss": `"other"`}, nil},
		{"iss number", map[string]string{"iss": `5`}, nil},
		{"iss missing", nil, []string{"iss"}},
		{"aud mismatch", map[string]string{"aud": `"other"`}, nil},
		{"aud number", map[string]string{"aud": `5`}, nil},
		{"aud array without audience", map[string]string{"aud": `["a","b"]`}, nil},
		{"aud array non-string", map[string]string{"aud": `["a",5]`}, nil},
		{"aud missing", nil, []string{"aud"}},
		{"sub empty", map[string]string{"sub": `""`}, nil},
		{"sub number", map[string]string{"sub": `7`}, nil},
		{"sub missing", nil, []string{"sub"}},
		{"iat string", map[string]string{"iat": `"123"`}, nil},
		{"iat missing", nil, []string{"iat"}},
		{"iat infinity", map[string]string{"iat": `1e999`}, nil},
		{"exp string", map[string]string{"exp": `"123"`}, nil},
		{"exp missing", nil, []string{"exp"}},
		{"exp infinity", map[string]string{"exp": `1e999`}, nil},
		{"exp negative", map[string]string{"exp": `-5`}, nil},
		{"nbf negative", map[string]string{"nbf": `-5`}, nil},
		{"nbf string", map[string]string{"nbf": `"x"`}, nil},
		{"nbf null", map[string]string{"nbf": `null`}, nil},
		{"nbf number-string", map[string]string{"nbf": `"10"`}, nil},
	}
	for _, c := range cases {
		if got := f.checkToken(f.ecKey, f.payload(c.over, c.omit...), "view", "cam1"); got != http.StatusUnauthorized {
			t.Fatalf("claim %s: got %d, want 401", c.name, got)
		}
	}
}

func TestTimeBoundaries(t *testing.T) {
	f := newFixture(t)
	n := fmt.Sprint
	cases := []struct {
		name   string
		over   map[string]string
		want   int
	}{
		{"exp = now-29 (inside leeway)", map[string]string{"exp": n(f.now - 29)}, http.StatusOK},
		{"exp = now-30 (leeway over)", map[string]string{"exp": n(f.now - 30)}, http.StatusUnauthorized},
		{"exp = now-30.1 (leeway over)", map[string]string{"exp": n(f.now-31) + ".9"}, http.StatusUnauthorized},
		{"iat = now+30", map[string]string{"iat": n(f.now + 30), "exp": n(f.now + 3600)}, http.StatusOK},
		{"iat = now+31", map[string]string{"iat": n(f.now + 31), "exp": n(f.now + 3600)}, http.StatusUnauthorized},
		{"nbf = now+29", map[string]string{"nbf": n(f.now + 29)}, http.StatusOK},
		{"nbf = now+30", map[string]string{"nbf": n(f.now + 30)}, http.StatusOK},
		{"nbf = now+31", map[string]string{"nbf": n(f.now + 31)}, http.StatusUnauthorized},
		{"exp-iat = 3600", map[string]string{"iat": n(f.now - 60), "exp": n(f.now + 3540)}, http.StatusOK},
		{"exp-iat = 3601", map[string]string{"iat": n(f.now - 60), "exp": n(f.now + 3541)}, http.StatusUnauthorized},
		{"nbf absent ok", map[string]string{"iat": n(f.now - 60), "exp": n(f.now + 600)}, http.StatusOK},
	}
	for _, c := range cases {
		if got := f.checkToken(f.ecKey, f.payload(c.over), "view", "cam1"); got != c.want {
			t.Fatalf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

func TestAudArrayContaining(t *testing.T) {
	f := newFixture(t)
	p := f.payload(map[string]string{"aud": `["x","audience-test","y"]`})
	if got := f.checkToken(f.ecKey, p, "view", "cam1"); got != http.StatusOK {
		t.Fatalf("aud array: got %d, want 200", got)
	}
}

func TestSignatureTamper(t *testing.T) {
	f := newFixture(t)
	tok := f.token(f.rsaKey, f.basePayload())
	segs := strings.Split(tok, ".")
	mid := len(segs[2]) / 2
	bad := segs[2][:mid] + string(segs[2][mid]+1) + segs[2][mid+1:]
	if got := f.checkResult(segs[0] + "." + segs[1] + "." + bad); got != http.StatusUnauthorized {
		t.Fatalf("tampered sig: got %d, want 401", got)
	}
	// Token signed with a key not in the set, under a known kid.
	rogue := newKeyFixture(t, "RS256", "kid-rsa")
	if got := f.checkResult(f.token(rogue, f.basePayload())); got != http.StatusUnauthorized {
		t.Fatalf("rogue key under known kid: got %d, want 401", got)
	}
	if got := f.checkResult(segs[0] + "." + segs[1] + "."); got != http.StatusUnauthorized {
		t.Fatalf("empty sig: got %d, want 401", got)
	}
}

func TestTokenShape(t *testing.T) {
	f := newFixture(t)
	for _, bad := range []string{"", "a", "a.b", "a.b.c.d", "." + f.token(f.ecKey, f.basePayload())} {
		if got := f.checkResult(bad); got != http.StatusUnauthorized {
			t.Fatalf("shape %q: got %d, want 401", bad, got)
		}
	}
}

func TestTokenLengthBoundary(t *testing.T) {
	f := newFixture(t)
	h := fmt.Sprintf(`{"alg":"ES256","typ":"at+jwt","kid":%q}`, f.ecKey.kid)
	hLen := len(b64s(h))
	// ES256 signature is 64 bytes -> 86 base64url characters.
	wantSeg := 8192 - hLen - 1 - 1 - 86
	pBase := f.basePayload()
	if len(b64s(pBase)) >= wantSeg {
		t.Fatal("base payload too long")
	}
	// Pick the padded payload byte length whose base64 is exactly wantSeg.
	pLen := 0
	for n := wantSeg * 3 / 4; n <= wantSeg*3/4+4; n++ {
		if (n+2)/3*4 == wantSeg {
			pLen = n
			break
		}
	}
	if pLen < len(pBase) {
		t.Fatalf("cannot pad payload to %d base64 chars", wantSeg)
	}
	p := pBase + strings.Repeat(" ", pLen-len(pBase))
	tok := f.tokenHeader(f.ecKey, h, p)
	if len(tok) != 8192 {
		t.Fatalf("token length %d, want 8192", len(tok))
	}
	if got := f.checkResult(tok); got != http.StatusOK {
		t.Fatalf("8192-char valid token: got %d, want 200", got)
	}
	tok += "A" // 8193 characters
	if got := f.checkResult(tok); got != http.StatusUnauthorized {
		t.Fatalf("8193-char token: got %d, want 401", got)
	}
}

func TestKeyStatedAlgAndUse(t *testing.T) {
	f := newFixture(t)
	k := newKeyFixture(t, "RS256", "kid-x")

	if err := k.key.Set("alg", "RS512"); err != nil {
		t.Fatal(err)
	}
	f.publish(k)
	if !f.store.fetch() {
		t.Fatal("fetch failed")
	}
	if got := f.checkValid(k); got != http.StatusUnauthorized {
		t.Fatalf("key alg mismatch: got %d, want 401", got)
	}

	if err := k.key.Set("alg", "RS256"); err != nil {
		t.Fatal(err)
	}
	if err := k.key.Set("use", "sig"); err != nil {
		t.Fatal(err)
	}
	f.publish(k)
	if !f.store.fetch() {
		t.Fatal("fetch failed")
	}
	if got := f.checkValid(k); got != http.StatusOK {
		t.Fatalf("key alg match + use sig: got %d, want 200", got)
	}

	if err := k.key.Set("use", "enc"); err != nil {
		t.Fatal(err)
	}
	f.publish(k)
	if !f.store.fetch() {
		t.Fatal("fetch failed")
	}
	if got := f.checkValid(k); got != http.StatusUnauthorized {
		t.Fatalf("use enc: got %d, want 401", got)
	}
}

func TestKeyKindMismatch(t *testing.T) {
	f := newFixture(t)
	cases := []struct{ alg string; kid string; signer *keyFixture }{
		{"RS256", f.ecKey.kid, f.rsaKey},  // RS256 header against EC key
		{"ES256", f.rsaKey.kid, f.ecKey},  // ES256 header against RSA key
		{"EdDSA", f.ecKey.kid, f.edKey},   // EdDSA header against EC key
		{"RS256", f.edKey.kid, f.rsaKey},  // RS256 header against OKP key
	}
	for _, c := range cases {
		h := fmt.Sprintf(`{"alg":%q,"typ":"at+jwt","kid":%q}`, c.alg, c.kid)
		tok := f.tokenHeader(c.signer, h, f.basePayload())
		if got := f.checkResult(tok); got != http.StatusUnauthorized {
			t.Fatalf("%s header against kid %s: got %d, want 401", c.alg, c.kid, got)
		}
	}
}

func TestSmallRSARefused(t *testing.T) {
	f := newFixture(t)
	k := newKeyFixture(t, "RS256", "kid-small", 1024)
	f.publish(k)
	if !f.store.fetch() {
		t.Fatal("fetch failed")
	}
	if got := f.checkValid(k); got != http.StatusUnauthorized {
		t.Fatalf("1024-bit RSA: got %d, want 401", got)
	}
}

func TestDuplicateKidUnusable(t *testing.T) {
	f := newFixture(t)
	a := newKeyFixture(t, "RS256", "dup")
	b := newKeyFixture(t, "RS256", "dup")
	f.publish(a, b)
	if !f.store.fetch() {
		t.Fatal("fetch failed")
	}
	if got := f.checkValid(a); got != http.StatusUnauthorized {
		t.Fatalf("duplicate kid: got %d, want 401", got)
	}
}

func TestUnparsableKeySkipped(t *testing.T) {
	f := newFixture(t)
	// A broken key must not stop the good key from being used.
	setData := string(serializeKeys(f.rsaKey))
	bad := `{"kty":"RSA","kid":"kid-bad","n":"!!!notbase64!!!","e":"AQAB"}`
	if !strings.HasSuffix(setData, "]}" ) {
		t.Fatalf("unexpected key set shape: %s", setData)
	}
	raw := setData[:len(setData)-2] + "," + bad + "]}"
	f.ks.publishRaw(http.StatusOK, []byte(raw))
	if !f.store.fetch() {
		t.Fatal("fetch failed")
	}
	if got := f.checkValid(f.rsaKey); got != http.StatusOK {
		t.Fatalf("broken key present: got %d, want 200", got)
	}
}

func TestKeyRemovedRefused(t *testing.T) {
	f := newFixture(t)
	if got := f.checkValid(f.rsaKey); got != http.StatusOK {
		t.Fatalf("before removal: got %d, want 200", got)
	}
	f.publish(f.ecKey, f.edKey)
	if !f.store.fetch() { // a periodic refresh does this within 5 s
		t.Fatal("fetch failed")
	}
	if got := f.checkValid(f.rsaKey); got != http.StatusUnauthorized {
		t.Fatalf("after removal: got %d, want 401", got)
	}
}

func TestClock(t *testing.T) {
	f := newFixture(t)
	if got := f.checkValid(f.ecKey); got != http.StatusOK {
		t.Fatalf("baseline: got %d, want 200", got)
	}
	for _, content := range []string{"", "abc", "12.5", "123abc", "-x", "1700000000 1700000001"} {
		if err := os.WriteFile(f.clockF, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := f.checkValid(f.ecKey); got != http.StatusServiceUnavailable {
			t.Fatalf("clock %q: got %d, want 503", content, got)
		}
	}
	os.Remove(f.clockF)
	if got := f.checkValid(f.ecKey); got != http.StatusServiceUnavailable {
		t.Fatalf("clock missing: got %d, want 503", got)
	}
}

func TestHTTPEndpoint(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		method, path, body string
		want               int
	}{
		{http.MethodGet, "/check", "", http.StatusMethodNotAllowed},
		{http.MethodPut, "/check", "", http.StatusMethodNotAllowed},
		{http.MethodDelete, "/check", "", http.StatusMethodNotAllowed},
		{http.MethodGet, "/", "", http.StatusNotFound},
		{http.MethodPost, "/", "", http.StatusNotFound},
		{http.MethodPost, "/check/extra", "", http.StatusNotFound},
		{http.MethodPost, "/other", "", http.StatusNotFound},
		{http.MethodPost, "/check", `not json`, http.StatusBadRequest},
		{http.MethodPost, "/check", ``, http.StatusBadRequest},
		{http.MethodPost, "/check", `[]`, http.StatusBadRequest},
		{http.MethodPost, "/check", `{}`, http.StatusBadRequest},
		{http.MethodPost, "/check", `{"token":"a","action":"b"}`, http.StatusBadRequest},
		{http.MethodPost, "/check", `{"token":"a","action":"b","camera":"c","x":1}`, http.StatusBadRequest},
		{http.MethodPost, "/check", `{"token":1,"action":"b","camera":"c"}`, http.StatusBadRequest},
		{http.MethodPost, "/check", `{"token":"a","action":"b","camera":null}`, http.StatusBadRequest},
		{http.MethodPost, "/check", `{"token":"a.b.c","action":"b","camera":"c"}`, http.StatusUnauthorized},
	}
	for _, c := range cases {
		req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		rec := httptest.NewRecorder()
		f.server.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Fatalf("%s %s body=%q: got %d, want %d", c.method, c.path, c.body, rec.Code, c.want)
		}
	}
	// 403 body must be {}.
	p := f.payload(map[string]string{"grants": `[]`})
	tok := f.token(f.ecKey, p)
	rec := f.do(fmt.Sprintf(`{"token":%q,"action":"view","camera":"cam1"}`, tok))
	if rec.Code != http.StatusForbidden || rec.Body.String() != "{}" {
		t.Fatalf("403: %d %q", rec.Code, rec.Body.String())
	}
	// 401 body must be {}.
	rec = f.do(`{"token":"x.y.z","action":"view","camera":"cam1"}`)
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != "{}" {
		t.Fatalf("401: %d %q", rec.Code, rec.Body.String())
	}
}
