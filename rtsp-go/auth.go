package main

import (
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

type challenge struct {
	scheme string
	params map[string]string
}

// parseChallenges parses WWW-Authenticate header values (one or more
// challenges per value).
func parseChallenges(values []string) []challenge {
	var out []challenge
	for _, v := range values {
		cur := -1
		i := 0
		for i < len(v) {
			for i < len(v) && (v[i] == ' ' || v[i] == '\t' || v[i] == ',') {
				i++
			}
			start := i
			for i < len(v) && v[i] != ' ' && v[i] != '\t' && v[i] != '=' && v[i] != ',' {
				i++
			}
			tok := v[start:i]
			if tok == "" {
				if i < len(v) {
					i++
				}
				continue
			}
			j := i
			for j < len(v) && (v[j] == ' ' || v[j] == '\t') {
				j++
			}
			if j < len(v) && v[j] == '=' {
				i = j + 1
				for i < len(v) && (v[i] == ' ' || v[i] == '\t') {
					i++
				}
				var val string
				if i < len(v) && v[i] == '"' {
					i++
					var sb strings.Builder
					for i < len(v) && v[i] != '"' {
						if v[i] == '\\' && i+1 < len(v) {
							i++
						}
						sb.WriteByte(v[i])
						i++
					}
					if i < len(v) {
						i++
					}
					val = sb.String()
				} else {
					s := i
					for i < len(v) && v[i] != ',' {
						i++
					}
					val = strings.TrimSpace(v[s:i])
				}
				if cur >= 0 {
					out[cur].params[strings.ToLower(tok)] = val
				}
			} else {
				out = append(out, challenge{scheme: strings.ToLower(tok), params: map[string]string{}})
				cur = len(out) - 1
			}
		}
	}
	return out
}

// chooseChallenge prefers Digest (MD5) over Basic.
func chooseChallenge(chs []challenge) *challenge {
	var basic *challenge
	for i := range chs {
		c := &chs[i]
		if c.scheme == "digest" {
			alg := c.params["algorithm"]
			if alg == "" || strings.EqualFold(alg, "MD5") {
				return c
			}
		}
		if c.scheme == "basic" && basic == nil {
			basic = c
		}
	}
	return basic
}

type authState struct {
	digest    bool
	user      string
	pass      string
	realm     string
	nonce     string
	opaque    string
	algorithm string
	qop       bool
	nc        uint32
}

func newAuth(c *challenge, user, pass string) *authState {
	a := &authState{user: user, pass: pass}
	if c.scheme != "digest" {
		return a
	}
	a.digest = true
	a.realm = c.params["realm"]
	a.nonce = c.params["nonce"]
	a.opaque = c.params["opaque"]
	a.algorithm = c.params["algorithm"]
	if q, ok := c.params["qop"]; ok {
		for _, o := range strings.Split(q, ",") {
			if strings.EqualFold(strings.TrimSpace(o), "auth") {
				a.qop = true
			}
		}
	}
	return a
}

func md5hex(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

func quoteParam(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "0123456789abcdef"
	}
	return hex.EncodeToString(b)
}

// header returns the Authorization header value for a request.
func (a *authState) header(method, uri string) string {
	if !a.digest {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(a.user+":"+a.pass))
	}
	ha1 := md5hex(a.user + ":" + a.realm + ":" + a.pass)
	ha2 := md5hex(method + ":" + uri)
	var b strings.Builder
	fmt.Fprintf(&b, `Digest username="%s", realm="%s", nonce="%s", uri="%s"`,
		quoteParam(a.user), quoteParam(a.realm), quoteParam(a.nonce), quoteParam(uri))
	if a.qop {
		a.nc++
		nc := fmt.Sprintf("%08x", a.nc)
		cnonce := randomHex(8)
		resp := md5hex(ha1 + ":" + a.nonce + ":" + nc + ":" + cnonce + ":auth:" + ha2)
		fmt.Fprintf(&b, `, response="%s", qop=auth, nc=%s, cnonce="%s"`, resp, nc, cnonce)
	} else {
		resp := md5hex(ha1 + ":" + a.nonce + ":" + ha2)
		fmt.Fprintf(&b, `, response="%s"`, resp)
	}
	if a.opaque != "" {
		fmt.Fprintf(&b, `, opaque="%s"`, quoteParam(a.opaque))
	}
	if a.algorithm != "" {
		fmt.Fprintf(&b, `, algorithm=%s`, a.algorithm)
	}
	return b.String()
}
