package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxTokenLen = 8192
	maxJWKS     = 256 * 1024
	maxBody     = 1 << 20
	fetchEvery  = 5 * time.Second
	retryEvery  = time.Second
	fetchLimit  = 2 * time.Second
	keyMaxAge   = 20 * time.Second
	skew        = 30.0
	maxExpIat   = 3600.0
)

var (
	errBad  = errors.New("invalid")
	b64url  = base64.RawURLEncoding.Strict()
	emptyJS = map[string]string{}
)

// ---------------------------------------------------------------------------
// Strict JSON: UTF-8, valid JSON, top-level value, no repeated object names.
// ---------------------------------------------------------------------------

func parseStrictJSON(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, errBad
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := parseValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errBad
	}
	return v, nil
}

func parseValue(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, errBad
	}
	return parseValueToken(dec, tok, depth)
}

func parseValueToken(dec *json.Decoder, tok json.Token, depth int) (any, error) {
	if depth > 512 {
		return nil, errBad
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			return parseObject(dec, depth+1)
		case '[':
			return parseArray(dec, depth+1)
		default:
			return nil, errBad
		}
	case string:
		return t, nil
	case json.Number:
		return t, nil
	case bool:
		return t, nil
	case nil:
		return nil, nil
	default:
		return nil, errBad
	}
}

func parseObject(dec *json.Decoder, depth int) (any, error) {
	m := make(map[string]any)
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, errBad
		}
		if d, ok := tok.(json.Delim); ok {
			if d == '}' {
				return m, nil
			}
			return nil, errBad
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errBad
		}
		if _, dup := m[key]; dup {
			return nil, errBad
		}
		v, err := parseValue(dec, depth)
		if err != nil {
			return nil, err
		}
		m[key] = v
	}
}

func parseArray(dec *json.Decoder, depth int) (any, error) {
	a := []any{}
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, errBad
		}
		if d, ok := tok.(json.Delim); ok {
			if d == ']' {
				return a, nil
			}
			return nil, errBad
		}
		v, err := parseValueToken(dec, tok, depth)
		if err != nil {
			return nil, err
		}
		a = append(a, v)
	}
}

// ---------------------------------------------------------------------------
// base64url
// ---------------------------------------------------------------------------

func decodeB64(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return nil, errBad
	}
	return b64url.DecodeString(s)
}

// ---------------------------------------------------------------------------
// Key set
// ---------------------------------------------------------------------------

type parsedKey struct {
	kid    string
	kty    string
	crv    string
	alg    string
	hasAlg bool
	use    string
	pub    any
}

type fetchCall struct {
	done chan struct{}
	ok   bool
}

type KeyManager struct {
	url    string
	client *http.Client

	mu       sync.RWMutex
	usable   map[string]*parsedKey
	present  map[string]bool
	lastGood time.Time

	fetchMu     sync.Mutex
	inFlight    *fetchCall
	lastUnknown time.Time
}

func newKeyManager(url string) *KeyManager {
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: fetchLimit, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: fetchLimit,
	}
	return &KeyManager{
		url: url,
		client: &http.Client{
			Transport: tr,
			Timeout:   fetchLimit,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		usable:  map[string]*parsedKey{},
		present: map[string]bool{},
	}
}

func (km *KeyManager) run() {
	for {
		start := time.Now()

		km.fetchMu.Lock()
		var call *fetchCall
		if km.inFlight != nil {
			call = km.inFlight
		} else {
			call = km.startFetchLocked()
		}
		km.fetchMu.Unlock()

		<-call.done
		if call.ok {
			// Keep the poll start-to-start at five seconds.
			if elapsed := time.Since(start); elapsed < fetchEvery {
				time.Sleep(fetchEvery - elapsed)
			}
		} else {
			time.Sleep(retryEvery)
		}
	}
}

func (km *KeyManager) startFetchLocked() *fetchCall {
	call := &fetchCall{done: make(chan struct{})}
	km.inFlight = call
	go km.doFetch(call)
	return call
}

func (km *KeyManager) doFetch(call *fetchCall) {
	usable, present, err := km.fetchKeys()

	km.mu.Lock()
	if err == nil {
		km.usable = usable
		km.present = present
		km.lastGood = time.Now()
	}
	km.mu.Unlock()

	km.fetchMu.Lock()
	call.ok = err == nil
	km.inFlight = nil
	close(call.done)
	km.fetchMu.Unlock()
}

func (km *KeyManager) fetchKeys() (map[string]*parsedKey, map[string]bool, error) {
	if km.url == "" {
		return nil, nil, errBad
	}
	resp, err := km.client.Get(km.url)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, nil, errBad
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKS+1))
	if err != nil {
		return nil, nil, err
	}
	if len(body) > maxJWKS {
		return nil, nil, errBad
	}
	return parseKeySet(body)
}

func parseKeySet(body []byte) (map[string]*parsedKey, map[string]bool, error) {
	if !utf8.Valid(body) {
		return nil, nil, errBad
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil || top == nil {
		return nil, nil, errBad
	}
	raw, ok := top["keys"]
	if !ok {
		return nil, nil, errBad
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, nil, errBad
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(trimmed, &arr); err != nil {
		return nil, nil, errBad
	}

	counts := make(map[string]int, len(arr))
	kids := make([]string, len(arr))
	hasKid := make([]bool, len(arr))
	for i, r := range arr {
		if kid, ok := extractKid(r); ok {
			kids[i] = kid
			hasKid[i] = true
			counts[kid]++
		}
	}

	usable := make(map[string]*parsedKey)
	present := make(map[string]bool)
	for i, r := range arr {
		if !hasKid[i] {
			continue
		}
		kid := kids[i]
		present[kid] = true
		if counts[kid] != 1 {
			continue
		}
		v, err := parseStrictJSON(r)
		if err != nil {
			continue
		}
		m, ok := v.(map[string]any)
		if !ok {
			continue
		}
		if pk, ok := parseJWK(m, kid); ok {
			usable[kid] = pk
		}
	}
	return usable, present, nil
}

func extractKid(raw []byte) (string, bool) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", false
	}
	kr, ok := m["kid"]
	if !ok {
		return "", false
	}
	var s string
	if err := json.Unmarshal(kr, &s); err != nil {
		return "", false
	}
	if s == "" {
		return "", false
	}
	return s, true
}

func parseJWK(m map[string]any, kid string) (*parsedKey, bool) {
	kty, ok := m["kty"].(string)
	if !ok {
		return nil, false
	}
	pk := &parsedKey{kid: kid, kty: kty}

	if v, has := m["use"]; has {
		s, ok := v.(string)
		if !ok || s != "sig" {
			return nil, false
		}
		pk.use = s
	}
	if v, has := m["alg"]; has {
		s, ok := v.(string)
		if !ok {
			return nil, false
		}
		pk.alg = s
		pk.hasAlg = true
	}

	switch kty {
	case "RSA":
		nStr, okN := m["n"].(string)
		if !okN {
			return nil, false
		}
		eStr, okE := m["e"].(string)
		if !okE {
			return nil, false
		}
		nBytes, errN := decodeB64(nStr)
		if errN != nil || len(nBytes) == 0 {
			return nil, false
		}
		eBytes, errE := decodeB64(eStr)
		if errE != nil || len(eBytes) == 0 {
			return nil, false
		}
		nVal := new(big.Int).SetBytes(nBytes)
		eVal := new(big.Int).SetBytes(eBytes)
		if nVal.Sign() <= 0 || nVal.BitLen() < 2048 || nVal.Bit(0) == 0 {
			return nil, false
		}
		if eVal.Sign() <= 0 || eVal.BitLen() > 31 {
			return nil, false
		}
		eInt := int(eVal.Int64())
		if eInt < 3 || eInt%2 == 0 {
			return nil, false
		}
		pk.pub = &rsa.PublicKey{N: nVal, E: eInt}

	case "EC":
		crvEC, okCrv := m["crv"].(string)
		if !okCrv || crvEC != "P-256" {
			return nil, false
		}
		xStrEC, okX := m["x"].(string)
		if !okX {
			return nil, false
		}
		yStrEC, okY := m["y"].(string)
		if !okY {
			return nil, false
		}
		xBytesEC, errX := decodeB64(xStrEC)
		if errX != nil || len(xBytesEC) != 32 {
			return nil, false
		}
		yBytesEC, errY := decodeB64(yStrEC)
		if errY != nil || len(yBytesEC) != 32 {
			return nil, false
		}
		xEC := new(big.Int).SetBytes(xBytesEC)
		yEC := new(big.Int).SetBytes(yBytesEC)
		curveEC := elliptic.P256()
		if !curveEC.IsOnCurve(xEC, yEC) {
			return nil, false
		}
		pk.crv = crvEC
		pk.pub = &ecdsa.PublicKey{Curve: curveEC, X: xEC, Y: yEC}

	case "OKP":
		crvOKP, okCrv := m["crv"].(string)
		if !okCrv || crvOKP != "Ed25519" {
			return nil, false
		}
		xStrOKP, okX := m["x"].(string)
		if !okX {
			return nil, false
		}
		xBytesOKP, errX := decodeB64(xStrOKP)
		if errX != nil || len(xBytesOKP) != ed25519.PublicKeySize {
			return nil, false
		}
		pk.crv = crvOKP
		pk.pub = ed25519.PublicKey(xBytesOKP)

	default:
		return nil, false
	}
	return pk, true
}

// ---------------------------------------------------------------------------
// Key lookup / freshness
// ---------------------------------------------------------------------------

func (km *KeyManager) isFresh() bool {
	km.mu.RLock()
	last := km.lastGood
	km.mu.RUnlock()
	return !last.IsZero() && time.Since(last) < keyMaxAge
}

// ensureFresh waits only for the very first fetch; later staleness is
// answered immediately with 503 as required.
func (km *KeyManager) ensureFresh() bool {
	km.mu.RLock()
	last := km.lastGood
	km.mu.RUnlock()

	if last.IsZero() {
		km.fetchMu.Lock()
		call := km.inFlight
		km.fetchMu.Unlock()
		if call != nil {
			<-call.done
		}
		km.mu.RLock()
		last = km.lastGood
		km.mu.RUnlock()
	}
	return !last.IsZero() && time.Since(last) < keyMaxAge
}

// getKey returns the usable key for kid. If the kid is absent it triggers a
// coalesced, rate-limited fetch and waits for it.
func (km *KeyManager) getKey(kid string) *parsedKey {
	km.mu.RLock()
	present := km.present[kid]
	pk := km.usable[kid]
	km.mu.RUnlock()
	if present {
		return pk
	}

	km.triggerUnknownFetch()

	km.mu.RLock()
	pk = km.usable[kid]
	km.mu.RUnlock()
	return pk
}

func (km *KeyManager) triggerUnknownFetch() {
	km.fetchMu.Lock()
	if km.inFlight != nil {
		call := km.inFlight
		km.fetchMu.Unlock()
		<-call.done
		return
	}
	if !km.lastUnknown.IsZero() && time.Since(km.lastUnknown) < time.Second {
		km.fetchMu.Unlock()
		return
	}
	km.lastUnknown = time.Now()
	call := km.startFetchLocked()
	km.fetchMu.Unlock()
	<-call.done
}

// ---------------------------------------------------------------------------
// Token validation
// ---------------------------------------------------------------------------

type grant struct {
	action string
	camera string
}

type parsedToken struct {
	sub          string
	alg          string
	kid          string
	signingInput string
	sig          []byte
	grants       []grant
}

func parseToken(token, issuer, audience string, now int64) (*parsedToken, bool) {
	if len(token) > maxTokenLen {
		return nil, false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, false
	}
	hb, err := decodeB64(parts[0])
	if err != nil {
		return nil, false
	}
	pb, err := decodeB64(parts[1])
	if err != nil {
		return nil, false
	}
	sig, err := decodeB64(parts[2])
	if err != nil {
		return nil, false
	}

	hv, err := parseStrictJSON(hb)
	if err != nil {
		return nil, false
	}
	pv, err := parseStrictJSON(pb)
	if err != nil {
		return nil, false
	}
	header, ok := hv.(map[string]any)
	if !ok {
		return nil, false
	}
	claims, ok := pv.(map[string]any)
	if !ok {
		return nil, false
	}

	alg, ok := header["alg"].(string)
	if !ok {
		return nil, false
	}
	switch alg {
	case "RS256", "ES256", "EdDSA":
	default:
		return nil, false
	}
	typ, ok := header["typ"].(string)
	if !ok || !strings.EqualFold(typ, "at+jwt") {
		return nil, false
	}
	kid, ok := header["kid"].(string)
	if !ok || kid == "" {
		return nil, false
	}
	if _, has := header["crit"]; has {
		return nil, false
	}

	iss, ok := claims["iss"].(string)
	if !ok || iss != issuer {
		return nil, false
	}
	sub, ok := claims["sub"].(string)
	if !ok || sub == "" {
		return nil, false
	}
	if !audienceOK(claims["aud"], audience) {
		return nil, false
	}

	expV, ok := claims["exp"]
	if !ok {
		return nil, false
	}
	exp, ok := numVal(expV)
	if !ok {
		return nil, false
	}
	iatV, ok := claims["iat"]
	if !ok {
		return nil, false
	}
	iat, ok := numVal(iatV)
	if !ok {
		return nil, false
	}
	hasNbf := false
	var nbf float64
	if nbfV, has := claims["nbf"]; has {
		hasNbf = true
		nbf, ok = numVal(nbfV)
		if !ok {
			return nil, false
		}
	}

	nowF := float64(now)
	if nowF >= exp+skew {
		return nil, false
	}
	if hasNbf && nowF < nbf-skew {
		return nil, false
	}
	if iat > nowF+skew {
		return nil, false
	}
	if exp > iat+maxExpIat {
		return nil, false
	}

	grants, ok := parseGrants(claims["grants"])
	if !ok {
		return nil, false
	}

	return &parsedToken{
		sub:          sub,
		alg:          alg,
		kid:          kid,
		signingInput: parts[0] + "." + parts[1],
		sig:          sig,
		grants:       grants,
	}, true
}

func numVal(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	if err != nil {
		return 0, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
		return 0, false
	}
	return f, true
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
		a, ok := m["action"].(string)
		if !ok {
			return nil, false
		}
		c, ok := m["camera"].(string)
		if !ok {
			return nil, false
		}
		out = append(out, grant{action: a, camera: c})
	}
	return out, true
}

func allowed(grants []grant, action, camera string) bool {
	for _, g := range grants {
		if g.action == action && (g.camera == camera || g.camera == "*") {
			return true
		}
	}
	return false
}

func verifySignature(pk *parsedKey, alg, signingInput string, sig []byte) bool {
	switch alg {
	case "RS256":
		rsaPub, ok := pk.pub.(*rsa.PublicKey)
		if !ok {
			return false
		}
		rsaSum := sha256.Sum256([]byte(signingInput))
		return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, rsaSum[:], sig) == nil

	case "ES256":
		ecPub, ok := pk.pub.(*ecdsa.PublicKey)
		if !ok {
			return false
		}
		if len(sig) != 64 {
			return false
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		order := ecPub.Curve.Params().N
		if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(order) >= 0 || s.Cmp(order) >= 0 {
			return false
		}
		ecSum := sha256.Sum256([]byte(signingInput))
		return ecdsa.Verify(ecPub, ecSum[:], r, s)

	case "EdDSA":
		edPub, ok := pk.pub.(ed25519.PublicKey)
		if !ok {
			return false
		}
		if len(edPub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
			return false
		}
		return ed25519.Verify(edPub, []byte(signingInput), sig)
	}
	return false
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

type checkRequest struct {
	token  string
	action string
	camera string
}

func parseCheckRequest(body []byte) (*checkRequest, bool) {
	v, err := parseStrictJSON(body)
	if err != nil {
		return nil, false
	}
	m, ok := v.(map[string]any)
	if !ok || len(m) != 3 {
		return nil, false
	}
	t, ok := m["token"].(string)
	if !ok {
		return nil, false
	}
	a, ok := m["action"].(string)
	if !ok {
		return nil, false
	}
	c, ok := m["camera"].(string)
	if !ok {
		return nil, false
	}
	return &checkRequest{token: t, action: a, camera: c}, true
}

func readClock(path string) (int64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		buf.Reset()
		buf.WriteString("{}")
	}
	b := buf.Bytes()
	if n := len(b); n > 0 && b[n-1] == '\n' {
		b = b[:n-1]
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

type server struct {
	km        *KeyManager
	issuer    string
	audience  string
	clockFile string
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/check" {
		writeJSON(w, http.StatusNotFound, emptyJS)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, emptyJS)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		writeJSON(w, http.StatusBadRequest, emptyJS)
		return
	}
	req, ok := parseCheckRequest(body)
	if !ok {
		writeJSON(w, http.StatusBadRequest, emptyJS)
		return
	}

	now, ok := readClock(s.clockFile)
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, emptyJS)
		return
	}
	if !s.km.ensureFresh() {
		writeJSON(w, http.StatusServiceUnavailable, emptyJS)
		return
	}

	pt, ok := parseToken(req.token, s.issuer, s.audience, now)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, emptyJS)
		return
	}

	pk := s.km.getKey(pt.kid)
	if !s.km.isFresh() {
		writeJSON(w, http.StatusServiceUnavailable, emptyJS)
		return
	}
	if pk == nil {
		writeJSON(w, http.StatusUnauthorized, emptyJS)
		return
	}
	if pk.hasAlg && pk.alg != pt.alg {
		writeJSON(w, http.StatusUnauthorized, emptyJS)
		return
	}
	if !verifySignature(pk, pt.alg, pt.signingInput, pt.sig) {
		writeJSON(w, http.StatusUnauthorized, emptyJS)
		return
	}
	if !allowed(pt.grants, req.action, req.camera) {
		writeJSON(w, http.StatusForbidden, emptyJS)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"sub": pt.sub})
}

func main() {
	km := newKeyManager(os.Getenv("JWKS_URL"))
	go km.run()

	s := &server{
		km:        km,
		issuer:    os.Getenv("ISSUER"),
		audience:  os.Getenv("AUDIENCE"),
		clockFile: os.Getenv("CLOCK_FILE"),
	}

	srv := &http.Server{
		Addr:              "127.0.0.1:" + os.Getenv("PORT"),
		Handler:           http.HandlerFunc(s.handle),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(srv.Serve(ln))
}
