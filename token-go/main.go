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
	maxTokenLen  = 8192
	maxJWKS      = 256 * 1024
	maxBody      = 1 << 20
	maxJSONDepth = 512

	fetchEvery  = 5 * time.Second
	retryEvery  = time.Second
	fetchLimit  = 2 * time.Second
	keyMaxAge   = 20 * time.Second
	initialWait = 500 * time.Millisecond

	skew      = 30.0
	maxExpIat = 3600.0
)

var (
	errBad = errors.New("invalid")
	b64url = base64.RawURLEncoding.Strict()
)

// ---------------------------------------------------------------------------
// Strict JSON: UTF-8, valid JSON, one top-level value, no repeated object
// names at any depth, and no unpaired surrogate escapes.
// ---------------------------------------------------------------------------

func parseStrictJSON(data []byte) (any, error) {
	if !utf8.Valid(data) || hasLoneSurrogate(data) {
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
	if depth > maxJSONDepth {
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
		if d, ok := tok.(json.Delim); ok && d == ']' {
			return a, nil
		}
		v, err := parseValueToken(dec, tok, depth)
		if err != nil {
			return nil, err
		}
		a = append(a, v)
	}
}

// hasLoneSurrogate reports whether the raw JSON bytes contain a \u escape for
// an unpaired surrogate. The JSON decoder would otherwise turn it into U+FFFD.
func hasLoneSurrogate(b []byte) bool {
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' {
			continue
		}
		if i+1 >= len(b) {
			return true
		}
		if b[i+1] != 'u' {
			i++ // skip the escaped character
			continue
		}
		if i+5 >= len(b) {
			return true
		}
		h := hex4(b[i+2 : i+6])
		i += 5
		if h < 0 {
			return true
		}
		if h >= 0xD800 && h <= 0xDBFF {
			if i+6 >= len(b) || b[i+1] != '\\' || b[i+2] != 'u' {
				return true
			}
			l := hex4(b[i+3 : i+7])
			if l < 0xDC00 || l > 0xDFFF {
				return true
			}
			i += 6
		} else if h >= 0xDC00 && h <= 0xDFFF {
			return true
		}
	}
	return false
}

func hex4(b []byte) int {
	if len(b) != 4 {
		return -1
	}
	v := 0
	for _, c := range b {
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= int(c - '0')
		case c >= 'a' && c <= 'f':
			v |= int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= int(c-'A') + 10
		default:
			return -1
		}
	}
	return v
}

// ---------------------------------------------------------------------------
// Canonical unpadded base64url.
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
	done    chan struct{}
	started time.Time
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
	lastAttempt time.Time
	lastOK      bool
	lastUnknown time.Time
}

func newKeyManager(url string) *KeyManager {
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: fetchLimit, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: fetchLimit,
		ExpectContinueTimeout: time.Second,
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
		km.fetchMu.Lock()
		// Wait out the cadence before starting a scheduled fetch. Any fetch,
		// including one an unknown kid triggered, refreshes the set, so a
		// recent fetch defers the poll instead of adding to it. This keeps
		// the set at most five seconds old while never exceeding the
		// one-fetch-a-second ceiling during an unknown-kid burst.
		if !km.lastAttempt.IsZero() {
			interval := fetchEvery
			if !km.lastOK {
				interval = retryEvery
			}
			if d := interval - time.Since(km.lastAttempt); d > 0 {
				km.fetchMu.Unlock()
				time.Sleep(d)
				continue
			}
		}
		call := km.inFlight
		if call == nil {
			call = km.startFetchLocked()
		}
		km.fetchMu.Unlock()

		<-call.done
	}
}

func (km *KeyManager) startFetchLocked() *fetchCall {
	call := &fetchCall{done: make(chan struct{}), started: time.Now()}
	km.inFlight = call
	km.lastAttempt = call.started
	go km.doFetch(call)
	return call
}

func (km *KeyManager) doFetch(call *fetchCall) {
	var usable map[string]*parsedKey
	var present map[string]bool
	var err error
	func() {
		defer func() {
			if recover() != nil {
				usable, present, err = nil, nil, errBad
			}
		}()
		usable, present, err = km.fetchKeys()
	}()

	km.mu.Lock()
	if err == nil {
		km.usable = usable
		km.present = present
		km.lastGood = time.Now()
	}
	km.mu.Unlock()

	km.fetchMu.Lock()
	km.lastOK = err == nil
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
			// Two keys with one kid make that kid unusable.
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
		crv, okCrv := m["crv"].(string)
		if !okCrv || crv != "P-256" {
			return nil, false
		}
		xStr, okX := m["x"].(string)
		if !okX {
			return nil, false
		}
		yStr, okY := m["y"].(string)
		if !okY {
			return nil, false
		}
		xBytes, errX := decodeB64(xStr)
		if errX != nil || len(xBytes) != 32 {
			return nil, false
		}
		yBytes, errY := decodeB64(yStr)
		if errY != nil || len(yBytes) != 32 {
			return nil, false
		}
		x := new(big.Int).SetBytes(xBytes)
		y := new(big.Int).SetBytes(yBytes)
		curve := elliptic.P256()
		if !curve.IsOnCurve(x, y) {
			return nil, false
		}
		pk.crv = crv
		pk.pub = &ecdsa.PublicKey{Curve: curve, X: x, Y: y}

	case "OKP":
		crv, okCrv := m["crv"].(string)
		if !okCrv || crv != "Ed25519" {
			return nil, false
		}
		xStr, okX := m["x"].(string)
		if !okX {
			return nil, false
		}
		xBytes, errX := decodeB64(xStr)
		if errX != nil || len(xBytes) != ed25519.PublicKeySize {
			return nil, false
		}
		pk.crv = crv
		pk.pub = ed25519.PublicKey(xBytes)

	default:
		return nil, false
	}
	return pk, true
}

// ---------------------------------------------------------------------------
// Key freshness and lookup
// ---------------------------------------------------------------------------

func (km *KeyManager) isFresh() bool {
	km.mu.RLock()
	last := km.lastGood
	km.mu.RUnlock()
	return !last.IsZero() && time.Since(last) < keyMaxAge
}

// ensureFresh makes sure there is a recent good fetch. It never waits on a
// stale set: after twenty seconds without a good fetch every check is 503.
func (km *KeyManager) ensureFresh() bool {
	km.mu.RLock()
	last := km.lastGood
	km.mu.RUnlock()

	if last.IsZero() {
		km.fetchMu.Lock()
		call := km.inFlight
		if call == nil && (km.lastAttempt.IsZero() || time.Since(km.lastAttempt) >= retryEvery) {
			call = km.startFetchLocked()
		}
		km.fetchMu.Unlock()

		if call != nil {
			timer := time.NewTimer(initialWait)
			select {
			case <-call.done:
			case <-timer.C:
			}
			timer.Stop()
		}

		km.mu.RLock()
		last = km.lastGood
		km.mu.RUnlock()
	}

	return !last.IsZero() && time.Since(last) < keyMaxAge
}

// getKey returns the usable key for kid. An unknown kid triggers a fetch and
// waits for it. A fetch that was already running when the lookup began might
// predate a very recent key addition, so in that one case one more fetch is
// made. Unknown-kid fetches are rate limited to one per second overall.
func (km *KeyManager) getKey(kid string) *parsedKey {
	t0 := time.Now()
	for i := 0; i < 2; i++ {
		km.mu.RLock()
		present := km.present[kid]
		pk := km.usable[kid]
		km.mu.RUnlock()
		if present {
			return pk
		}
		started := km.fetchUnknown()
		if !started.Before(t0) {
			break
		}
	}
	km.mu.RLock()
	pk := km.usable[kid]
	km.mu.RUnlock()
	return pk
}

// fetchUnknown waits for an in-flight fetch, or starts one as soon as the
// one-per-second unknown-kid budget allows, and returns its start time.
func (km *KeyManager) fetchUnknown() time.Time {
	for {
		km.fetchMu.Lock()
		if call := km.inFlight; call != nil {
			started := call.started
			km.fetchMu.Unlock()
			<-call.done
			return started
		}
		now := time.Now()
		if !km.lastUnknown.IsZero() {
			if d := time.Second - now.Sub(km.lastUnknown); d > 0 {
				km.fetchMu.Unlock()
				time.Sleep(d)
				continue
			}
		}
		km.lastUnknown = now
		call := km.startFetchLocked()
		km.fetchMu.Unlock()
		<-call.done
		return call.started
	}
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

	exp, ok := numVal(claims["exp"])
	if !ok {
		return nil, false
	}
	iat, ok := numVal(claims["iat"])
	if !ok {
		return nil, false
	}
	var nbf float64
	hasNbf := false
	if v, has := claims["nbf"]; has {
		nbf, ok = numVal(v)
		if !ok {
			return nil, false
		}
		hasNbf = true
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
		sum := sha256.Sum256([]byte(signingInput))
		return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, sum[:], sig) == nil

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
		sum := sha256.Sum256([]byte(signingInput))
		return ecdsa.Verify(ecPub, sum[:], r, s)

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

type subResponse struct {
	Sub string `json:"sub"`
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
		writeJSON(w, http.StatusNotFound, struct{}{})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, struct{}{})
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		writeJSON(w, http.StatusBadRequest, struct{}{})
		return
	}
	req, ok := parseCheckRequest(body)
	if !ok {
		writeJSON(w, http.StatusBadRequest, struct{}{})
		return
	}

	now, ok := readClock(s.clockFile)
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, struct{}{})
		return
	}
	if !s.km.ensureFresh() {
		writeJSON(w, http.StatusServiceUnavailable, struct{}{})
		return
	}

	pt, ok := parseToken(req.token, s.issuer, s.audience, now)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, struct{}{})
		return
	}

	pk := s.km.getKey(pt.kid)
	if !s.km.isFresh() {
		writeJSON(w, http.StatusServiceUnavailable, struct{}{})
		return
	}
	if pk == nil {
		writeJSON(w, http.StatusUnauthorized, struct{}{})
		return
	}
	if pk.hasAlg && pk.alg != pt.alg {
		writeJSON(w, http.StatusUnauthorized, struct{}{})
		return
	}
	if !verifySignature(pk, pt.alg, pt.signingInput, pt.sig) {
		writeJSON(w, http.StatusUnauthorized, struct{}{})
		return
	}
	if !allowed(pt.grants, req.action, req.camera) {
		writeJSON(w, http.StatusForbidden, struct{}{})
		return
	}

	writeJSON(w, http.StatusOK, subResponse{Sub: pt.sub})
}

func listenAddr(port string) string {
	p := strings.TrimSpace(port)
	if p == "" {
		return "127.0.0.1:8080"
	}
	if strings.HasPrefix(p, ":") {
		return "127.0.0.1" + p
	}
	if !strings.Contains(p, ":") {
		return "127.0.0.1:" + p
	}
	// A full address was supplied; pin localhost to IPv4 so a client using
	// 127.0.0.1 reaches us even where localhost resolves to ::1 first.
	if strings.HasPrefix(p, "localhost:") {
		return "127.0.0.1:" + strings.TrimPrefix(p, "localhost:")
	}
	return p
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
		Addr:              listenAddr(os.Getenv("PORT")),
		Handler:           http.HandlerFunc(s.handle),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(srv.Serve(ln))
}
