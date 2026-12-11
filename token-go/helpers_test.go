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
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	tIss = "issuer-1"
	tAud = "audience-1"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// ---- key material ----

var (
	keyOnce      sync.Once
	ecKeyCached  *ecdsa.PrivateKey
	rsaKeyCached *rsa.PrivateKey
	edKeyCached  ed25519.PrivateKey
	edPubCached  ed25519.PublicKey
	otherEC      *ecdsa.PrivateKey
)

func initKeys(t *testing.T) {
	t.Helper()
	keyOnce.Do(func() {
		var err error
		ecKeyCached, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		otherEC, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		rsaKeyCached, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		edPubCached, edKeyCached, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
	})
}

func ecKey(t *testing.T) *ecdsa.PrivateKey    { initKeys(t); return ecKeyCached }
func rsaKey(t *testing.T) *rsa.PrivateKey     { initKeys(t); return rsaKeyCached }
func edKey(t *testing.T) ed25519.PrivateKey   { initKeys(t); return edKeyCached }
func edPub(t *testing.T) ed25519.PublicKey    { initKeys(t); return edPubCached }
func otherECKey(t *testing.T) *ecdsa.PrivateKey { initKeys(t); return otherEC }

func pad32(b []byte) []byte {
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

// ---- JWK builders ----

func jwkRSA(k *rsa.PrivateKey, kid string) map[string]interface{} {
	return map[string]interface{}{
		"kty": "RSA", "kid": kid, "use": "sig",
		"n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes()),
	}
}

func jwkEC(k *ecdsa.PrivateKey, kid string) map[string]interface{} {
	return map[string]interface{}{
		"kty": "EC", "crv": "P-256", "kid": kid, "use": "sig",
		"x": b64(pad32(k.X.Bytes())), "y": b64(pad32(k.Y.Bytes())),
	}
}

func jwkEd(k ed25519.PublicKey, kid string) map[string]interface{} {
	return map[string]interface{}{
		"kty": "OKP", "crv": "Ed25519", "kid": kid, "use": "sig", "x": b64(k),
	}
}

func jwksBlob(keys ...map[string]interface{}) []byte {
	arr := make([]interface{}, len(keys))
	for i, k := range keys {
		arr[i] = k
	}
	b, _ := json.Marshal(map[string]interface{}{"keys": arr})
	return b
}

// ---- token creation ----

func headerOf(kid, alg string) string {
	return `{"alg":"` + alg + `","typ":"at+jwt","kid":"` + kid + `"}`
}

func signToken(t *testing.T, alg string, key interface{}, header, payload string) string {
	t.Helper()
	si := b64([]byte(header)) + "." + b64([]byte(payload))
	var sig []byte
	switch alg {
	case "RS256":
		sum := sha256.Sum256([]byte(si))
		var err error
		sig, err = rsa.SignPKCS1v15(rand.Reader, key.(*rsa.PrivateKey), crypto.SHA256, sum[:])
		must(t, err)
	case "ES256":
		sum := sha256.Sum256([]byte(si))
		r, s, err := ecdsa.Sign(rand.Reader, key.(*ecdsa.PrivateKey), sum[:])
		must(t, err)
		sig = make([]byte, 64)
		copy(sig[32-len(r.Bytes()):32], r.Bytes())
		copy(sig[64-len(s.Bytes()):64], s.Bytes())
	case "EdDSA":
		sig = ed25519.Sign(key.(ed25519.PrivateKey), []byte(si))
	default:
		t.Fatalf("unknown alg %q", alg)
	}
	return si + "." + b64(sig)
}

func claimsAt(now int64) map[string]interface{} {
	return map[string]interface{}{
		"iss":  tIss,
		"aud":  tAud,
		"sub":  "alice",
		"iat":  json.Number(strconv.FormatInt(now-10, 10)),
		"exp":  json.Number(strconv.FormatInt(now+120, 10)),
		"grants": []interface{}{
			map[string]interface{}{"action": "view", "camera": "cam1"},
		},
	}
}

func claimsJSON(t *testing.T, m map[string]interface{}) string {
	t.Helper()
	b, err := json.Marshal(m)
	must(t, err)
	return string(b)
}

// ---- key server ----

type keyServer struct {
	mu    sync.Mutex
	body  []byte
	code  int
	delay time.Duration
	paths []string // every requested path, in order, for foreignPaths
	hits  atomic.Int64
}

func (ks *keyServer) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ks.hits.Add(1)
		ks.mu.Lock()
		ks.paths = append(ks.paths, r.URL.Path)
		d, code, body := ks.delay, ks.code, ks.body
		ks.mu.Unlock()
		if d > 0 {
			time.Sleep(d)
		}
		w.Header().Set("Content-Type", "application/json")
		if code != 0 {
			w.WriteHeader(code)
			w.Write([]byte("{}"))
			return
		}
		if body == nil {
			body = []byte(`{"keys":[]}`)
		}
		w.Write(body)
	}
}

func (ks *keyServer) setBlob(b []byte) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.body = b
}

func (ks *keyServer) setKeys(keys ...map[string]interface{}) { ks.setBlob(jwksBlob(keys...)) }

func (ks *keyServer) setCode(c int) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.code = c
}

func (ks *keyServer) setDelay(d time.Duration) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.delay = d
}

// foreignPaths lists requests for any path other than the key set path.
func (ks *keyServer) foreignPaths() []string {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	var out []string
	for _, p := range ks.paths {
		if p != "/" {
			out = append(out, p)
		}
	}
	return out
}

// ---- environment ----

type testEnv struct {
	h     *server
	ks    *keyServer
	ksURL string
	clock string
	cache *jwksCache
}

func setup(t *testing.T) *testEnv {
	t.Helper()
	ks := &keyServer{}
	ks.setBlob([]byte(`{"keys":[]}`))
	ksSrv := httptest.NewServer(ks.handler())
	t.Cleanup(ksSrv.Close)
	clock := filepath.Join(t.TempDir(), "clock")
	e := &testEnv{ks: ks, ksURL: ksSrv.URL, clock: clock}
	e.setClock(time.Now().Unix())
	cache := newCache(ksSrv.URL)
	go cache.run()
	t.Cleanup(cache.close)
	e.cache = cache
	e.h = &server{cfg: config{Issuer: tIss, Audience: tAud, JWKSURL: ksSrv.URL, ClockFile: clock}, cache: cache}
	deadline := time.Now().Add(3 * time.Second)
	for !cache.fresh() {
		if time.Now().After(deadline) {
			t.Fatal("no good key set fetch within 3s")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return e
}

func (e *testEnv) setClock(v int64) {
	if err := os.WriteFile(e.clock, []byte(strconv.FormatInt(v, 10)+"\n"), 0o644); err != nil {
		panic(err)
	}
}

func (e *testEnv) post(body string) (int, string) {
	req := httptest.NewRequest("POST", "/check", strings.NewReader(body))
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func (e *testEnv) check(token, action, camera string) (int, string) {
	b, _ := json.Marshal(map[string]string{"token": token, "action": action, "camera": camera})
	return e.post(string(b))
}

func (e *testEnv) checkNow(t *testing.T, token, action, camera string) (int, string) {
	t.Helper()
	return e.check(token, action, camera)
}

// waitKid blocks until kid appears in the cached key set.
func waitKid(t *testing.T, e *testEnv, kid string) {
	t.Helper()
	deadline := time.Now().Add(7 * time.Second)
	for {
		if s, _ := e.cache.lookup(kid); s != nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("kid %q never appeared in the key set", kid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// waitHits blocks until the key server has been hit n more times, and
// reports how long that took.
func waitHits(t *testing.T, e *testEnv, n int64) time.Duration {
	t.Helper()
	start := time.Now()
	before := e.ks.hits.Load()
	deadline := start.Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if e.ks.hits.Load() >= before+n {
			return time.Since(start)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("key server did not get %d more hits", n)
	return 0
}

// refreshNow makes the fetch loop perform one fetch attempt as soon as its
// rate limit allows and waits until that attempt has completed.
func refreshNow(t *testing.T, e *testEnv) {
	t.Helper()
	gen := e.cache.requestFetch()
	e.cache.waitForFetch(gen, 3*time.Second)
	e.cache.mu.Lock()
	g := e.cache.gen
	e.cache.mu.Unlock()
	if g == gen {
		t.Fatal("forced fetch did not complete")
	}
}

// installES publishes the shared EC key and waits until it is usable.
func installES(t *testing.T, e *testEnv, kid string) {
	t.Helper()
	e.ks.setKeys(jwkEC(ecKey(t), kid))
	refreshNow(t, e)
	waitKid(t, e, kid)
}
