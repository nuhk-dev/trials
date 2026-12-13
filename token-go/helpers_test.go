package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
)

const (
	testIssuer   = "issuer-test"
	testAudience = "audience-test"
)

func b64s(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
func b64b(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// keyFixture is a generated signing key plus its JWK.
type keyFixture struct {
	alg  string
	kid  string
	priv any
	key  jwk.Key
}

func newKeyFixture(t *testing.T, alg, kid string, bits ...int) *keyFixture {
	t.Helper()
	var priv, pub any
	switch alg {
	case "RS256":
		b := 2048
		if len(bits) > 0 {
			b = bits[0]
		}
		k, err := rsa.GenerateKey(rand.Reader, b)
		if err != nil {
			t.Fatal(err)
		}
		priv, pub = k, &k.PublicKey
	case "ES256":
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		priv, pub = k, &k.PublicKey
	case "EdDSA":
		p, s, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		priv, pub = s, p
	default:
		t.Fatalf("unknown alg %q", alg)
	}
	jk, err := jwk.FromRaw(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := jk.Set("kid", kid); err != nil {
		t.Fatal(err)
	}
	return &keyFixture{alg: alg, kid: kid, priv: priv, key: jk}
}

func (f *keyFixture) sign(t *testing.T, input []byte) []byte {
	t.Helper()
	switch f.alg {
	case "RS256":
		sum := sha256.Sum256(input)
		sig, err := rsa.SignPKCS1v15(rand.Reader, f.priv.(*rsa.PrivateKey), crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	case "ES256":
		sum := sha256.Sum256(input)
		r, s, err := ecdsa.Sign(rand.Reader, f.priv.(*ecdsa.PrivateKey), sum[:])
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return sig
	case "EdDSA":
		return ed25519.Sign(f.priv.(ed25519.PrivateKey), input)
	}
	t.Fatalf("unknown alg %q", f.alg)
	return nil
}

// keyServer is a configurable JWKS endpoint for tests.
type keyServer struct {
	mu     sync.Mutex
	status int
	data   []byte
	hits   int
	delay  time.Duration
}

func (ks *keyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ks.mu.Lock()
	st, d, data := ks.status, ks.delay, ks.data
	ks.hits++
	ks.mu.Unlock()
	if d > 0 {
		time.Sleep(d)
	}
	if st != http.StatusOK {
		w.WriteHeader(st)
		return
	}
	_, _ = w.Write(data)
}

func (ks *keyServer) publish(keys ...*keyFixture) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.status = http.StatusOK
	ks.data = serializeKeys(keys...)
}

// serializeKeys renders the keys as a JSON Web Key Set.
func serializeKeys(keys ...*keyFixture) []byte {
	set := jwk.NewSet()
	for _, k := range keys {
		if err := set.AddKey(k.key); err != nil {
			panic(err)
		}
	}
	data, err := json.Marshal(set)
	if err != nil {
		panic(err)
	}
	return data
}

func (ks *keyServer) publishRaw(status int, data []byte) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.status = status
	ks.data = data
}

func (ks *keyServer) requestCount() int {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.hits
}

// fixture wires a store, key server, clock file and server together.
type fixture struct {
	t      *testing.T
	server *server
	store  *store
	ks     *keyServer
	url    string
	clockF string
	now    int64
	rsaKey *keyFixture
	ecKey  *keyFixture
	edKey  *keyFixture
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ks := &keyServer{status: http.StatusOK}
	srv := httptest.NewServer(ks)
	t.Cleanup(srv.Close)

	f := &fixture{t: t, ks: ks, url: srv.URL, now: time.Now().Unix()}
	f.rsaKey = newKeyFixture(t, "RS256", "kid-rsa")
	f.ecKey = newKeyFixture(t, "ES256", "kid-es")
	f.edKey = newKeyFixture(t, "EdDSA", "kid-ed")
	f.publish(f.rsaKey, f.ecKey, f.edKey)

	f.store = newStore(srv.URL)
	if !f.store.fetch() {
		t.Fatal("initial fetch failed")
	}

	f.clockF = filepath.Join(t.TempDir(), "clock")
	f.setClock(f.now)

	f.server = &server{
		cfg:   config{issuer: testIssuer, audience: testAudience, clockFile: f.clockF},
		store: f.store,
	}
	return f
}

func (f *fixture) publish(keys ...*keyFixture) { f.ks.publish(keys...) }

func (f *fixture) setClock(sec int64) {
	f.now = sec
	if err := os.WriteFile(f.clockF, []byte(fmt.Sprintf("%d\n", sec)), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// basePayload is a valid payload with one grant view/cam1.
func (f *fixture) basePayload() string {
	return fmt.Sprintf(
		`{"iss":%q,"aud":%q,"sub":"user-1","iat":%d,"exp":%d,"nbf":%d,`+
			`"grants":[{"action":"view","camera":"cam1"}]}`,
		testIssuer, testAudience, f.now-60, f.now+600, f.now-60)
}

func (f *fixture) token(k *keyFixture, payload string) string {
	h := fmt.Sprintf(`{"alg":%q,"typ":"at+jwt","kid":%q}`, k.alg, k.kid)
	return f.tokenHeader(k, h, payload)
}

func (f *fixture) tokenHeader(k *keyFixture, headerJSON, payload string) string {
	h := b64s(headerJSON)
	p := b64s(payload)
	input := h + "." + p
	return input + "." + b64b(k.sign(f.t, []byte(input)))
}

// do performs POST /check with a raw body.
func (f *fixture) do(body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/check", strings.NewReader(body))
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

// checkToken posts a token built from payload with key k.
func (f *fixture) checkToken(k *keyFixture, payload, action, camera string) int {
	tok := f.token(k, payload)
	body := fmt.Sprintf(`{"token":%q,"action":%q,"camera":%q}`, tok, action, camera)
	return f.do(body).Code
}

func (f *fixture) checkValid(k *keyFixture) int {
	return f.checkToken(k, f.basePayload(), "view", "cam1")
}
