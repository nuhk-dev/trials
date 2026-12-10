package main

import (
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// authState is a parsed challenge we can answer.
type authState struct {
	digest  bool
	realm   string
	nonce   string
	opaque  string
	qop     string // "auth" if offered
	user    string
	pass    string
}

// splitAuthParams parses `realm="x", nonce="y", qop="auth"` style params,
// tolerating quoted and unquoted values.
func splitAuthParams(s string) map[string]string {
	out := map[string]string{}
	for len(s) > 0 {
		i := strings.IndexByte(s, '=')
		if i < 0 {
			break
		}
		key := strings.TrimSpace(s[:i])
		s = s[i+1:]
		var val string
		if len(s) > 0 && s[0] == '"' {
			end := strings.IndexByte(s[1:], '"')
			if end < 0 {
				val = s[1:]
				s = ""
			} else {
				val = s[1 : 1+end]
				s = s[2+end:]
			}
		} else {
			end := strings.IndexByte(s, ',')
			if end < 0 {
				val = s
				s = ""
			} else {
				val = s[:end]
				s = s[end:]
			}
			val = strings.TrimSpace(val)
		}
		if _, exists := out[key]; !exists {
			out[strings.ToLower(key)] = val
		}
		if len(s) > 0 && s[0] == ',' {
			s = s[1:]
		}
	}
	return out
}

// parseChallenges picks a challenge from WWW-Authenticate values.
// Digest wins when offered (RFC 2617); otherwise Basic.
func parseChallenges(values []string, user, pass string) *authState {
	var basic *authState
	for _, v := range values {
		v = strings.TrimSpace(v)
		lv := strings.ToLower(v)
		switch {
		case strings.HasPrefix(lv, "digest"):
			p := splitAuthParams(strings.TrimSpace(v[len("digest"):]))
			qop := ""
			for _, q := range strings.Split(p["qop"], ",") {
				if strings.TrimSpace(strings.ToLower(q)) == "auth" {
					qop = "auth"
				}
			}
			return &authState{
				digest: true, realm: p["realm"], nonce: p["nonce"],
				opaque: p["opaque"], qop: qop, user: user, pass: pass,
			}
		case strings.HasPrefix(lv, "basic"):
			if basic == nil {
				p := splitAuthParams(strings.TrimSpace(v[len("basic"):]))
				basic = &authState{realm: p["realm"], user: user, pass: pass}
			}
		}
	}
	return basic
}

func (a *authState) stale(values []string) bool {
	for _, v := range values {
		if strings.Contains(strings.ToLower(v), "stale=true") || strings.Contains(strings.ToLower(v), `stale="true"`) {
			return true
		}
	}
	return false
}

func md5hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// header builds an Authorization header value for method/uri.
func (a *authState) header(method, uri string, nc int) string {
	if !a.digest {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(a.user+":"+a.pass))
	}
	ha1 := md5hex(a.user + ":" + a.realm + ":" + a.pass)
	ha2 := md5hex(method + ":" + uri)
	parts := []string{
		`username="` + a.user + `"`,
		`realm="` + a.realm + `"`,
		`nonce="` + a.nonce + `"`,
		`uri="` + uri + `"`,
		`algorithm=MD5`,
	}
	var resp string
	if a.qop == "auth" {
		ncs := fmt.Sprintf("%08x", nc)
		cn := cnonce()
		resp = md5hex(ha1 + ":" + a.nonce + ":" + ncs + ":" + cn + ":auth:" + ha2)
		parts = append(parts, `qop=auth`, `nc=`+ncs, `cnonce="`+cn+`"`)
	} else {
		resp = md5hex(ha1 + ":" + a.nonce + ":" + ha2)
	}
	parts = append(parts, `response="`+resp+`"`)
	if a.opaque != "" {
		parts = append(parts, `opaque="`+a.opaque+`"`)
	}
	return "Digest " + strings.Join(parts, ", ")
}

func cnonce() string {
	var b [8]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
