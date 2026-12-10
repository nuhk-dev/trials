package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strconv"
	"unicode/utf8"
)

var (
	userRe   = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	cameraRe = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	idRe     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	intRe    = regexp.MustCompile(`^-?[0-9]{1,18}$`)
)

var (
	roleSet = map[string]bool{"admin": true, "member": true, "device": true}
	kindSet = map[string]bool{"person": true, "vehicle": true, "animal": true, "motion": true}
	lvlSet  = map[string]bool{"view": true, "manage": true}
)

// strictObject decodes a JSON object rejecting anything else, trailing
// tokens, and leaving every value as its raw token for per-field checks.
func strictObject(raw []byte) (map[string]json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errBad
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, errBad
	}
	if dec.More() {
		return nil, errBad
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errBad
	}
	out := make(map[string]json.RawMessage, len(m))
	for k, val := range m {
		switch t := val.(type) {
		case json.Number:
			out[k] = json.RawMessage(t)
		default:
			b, err := json.Marshal(t)
			if err != nil {
				return nil, errBad
			}
			out[k] = b
		}
	}
	return out, nil
}

func onlyKeys(m map[string]json.RawMessage, allowed ...string) error {
	for k := range m {
		ok := false
		for _, a := range allowed {
			if k == a {
				ok = true
				break
			}
		}
		if !ok {
			return errBad
		}
	}
	return nil
}

func strField(m map[string]json.RawMessage, key string, required bool) (string, error) {
	raw, ok := m[key]
	if !ok {
		if required {
			return "", errBad
		}
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", errBad
	}
	return s, nil
}

func intField(m map[string]json.RawMessage, key string, required bool) (int64, error) {
	raw, ok := m[key]
	if !ok {
		if required {
			return 0, errBad
		}
		return 0, nil
	}
	s := string(raw)
	if !intRe.MatchString(s) {
		return 0, errBad
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, errBad
	}
	return n, nil
}

func parseNonnegInt(s string) (int64, bool) {
	if !intRe.MatchString(s) {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

type eventInput struct {
	camera string
	at     int64
	kind   string
	labels []string
}

func parseEventBody(raw []byte) (*eventInput, error) {
	m, err := strictObject(raw)
	if err != nil {
		return nil, err
	}
	if err := onlyKeys(m, "camera", "at", "kind", "labels"); err != nil {
		return nil, err
	}
	in := &eventInput{}
	if in.camera, err = strField(m, "camera", true); err != nil {
		return nil, err
	}
	if !cameraRe.MatchString(in.camera) {
		return nil, errBad
	}
	if in.at, err = intField(m, "at", true); err != nil {
		return nil, err
	}
	if in.at < 0 {
		return nil, errBad
	}
	if in.kind, err = strField(m, "kind", true); err != nil {
		return nil, err
	}
	if !kindSet[in.kind] {
		return nil, errBad
	}
	rawLabels, ok := m["labels"]
	if !ok {
		return nil, errBad
	}
	var items []json.RawMessage
	if err := json.Unmarshal(rawLabels, &items); err != nil || len(items) > 16 {
		return nil, errBad
	}
	in.labels = make([]string, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, it := range items {
		var s string
		if err := json.Unmarshal(it, &s); err != nil {
			return nil, errBad
		}
		n := utf8.RuneCountInString(s)
		if n < 1 || n > 40 || seen[s] {
			return nil, errBad
		}
		seen[s] = true
		in.labels = append(in.labels, s)
	}
	return in, nil
}

func parseNoteBody(raw []byte) (string, error) {
	m, err := strictObject(raw)
	if err != nil {
		return "", err
	}
	if err := onlyKeys(m, "note"); err != nil {
		return "", err
	}
	note, err := strField(m, "note", true)
	if err != nil {
		return "", err
	}
	if utf8.RuneCountInString(note) > 2000 {
		return "", errBad
	}
	return note, nil
}

// canonicalBytes is the idempotency body hash: fields in a fixed order, so
// JSON key order or whitespace cannot change the hash, while the label order
// is significant.
func canonicalBytes(in *eventInput) string {
	labels := in.labels
	if labels == nil {
		labels = []string{}
	}
	b, _ := json.Marshal(struct {
		Camera string   `json:"camera"`
		At     int64    `json:"at"`
		Kind   string   `json:"kind"`
		Labels []string `json:"labels"`
	}{in.camera, in.at, in.kind, labels})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// genID is the event id the service makes: 32 lowercase hex characters.
func genID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// The list cursor is an opaque "at id" pair, base64url without padding.
func encodeCursor(at int64, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(at, 10) + " " + id))
}

func decodeCursor(s string) (int64, string, bool) {
	if len(s) == 0 || len(s) > 512 {
		return 0, "", false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return 0, "", false
	}
	sp := -1
	for i, c := range b {
		if c == ' ' {
			if sp >= 0 {
				return 0, "", false
			}
			sp = i
		}
	}
	if sp <= 0 || sp == len(b)-1 {
		return 0, "", false
	}
	at, ok := parseNonnegInt(string(b[:sp]))
	if !ok {
		return 0, "", false
	}
	id := string(b[sp+1:])
	if !idRe.MatchString(id) {
		return 0, "", false
	}
	return at, id, true
}
