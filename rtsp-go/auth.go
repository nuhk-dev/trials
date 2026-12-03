package main

import (
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// authState is the credentials state of one connection (guarded by session.wmu).
type authState struct {
	active    bool
	digest    bool
	user      string
	pass      string
	realm     string
	nonce     string
	opaque    string
	algorithm string
	qop       bool
	nc        int
}

func md5hex(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

// header builds the Authorization header value for one request.
func (a *authState) header(method, uri string) string {
	if !a.digest {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(a.user+":"+a.pass))
	}
	ha1 := md5hex(a.user + ":" + a.realm + ":" + a.pass)
	ha2 := md5hex(method + ":" + uri)
	var b strings.Builder
	fmt.Fprintf(&b, `Digest username="%s", realm="%s", nonce="%s", uri="%s"`, a.user, a.realm, a.nonce, uri)
	if a.qop {
		a.nc++
		nc := fmt.Sprintf("%08x", a.nc)
		var rb [8]byte
		rand.Read(rb[:])
		cnonce := hex.EncodeToString(rb[:])
		resp := md5hex(ha1 + ":" + a.nonce + ":" + nc + ":" + cnonce + ":auth:" + ha2)
		fmt.Fprintf(&b, `, response="%s", qop=auth, nc=%s, cnonce="%s"`, resp, nc, cnonce)
	} else {
		resp := md5hex(ha1 + ":" + a.nonce + ":" + ha2)
		fmt.Fprintf(&b, `, response="%s"`, resp)
	}
	if a.algorithm != "" {
		fmt.Fprintf(&b, `, algorithm=%s`, a.algorithm)
	}
	if a.opaque != "" {
		fmt.Fprintf(&b, `, opaque="%s"`, a.opaque)
	}
	return b.String()
}

type challenge struct {
	digest    bool
	realm     string
	nonce     string
	opaque    string
	algorithm string
	qop       bool
	stale     bool
}

// pickChallenge chooses Digest (MD5) when offered, else Basic.
func pickChallenge(vals []string) (challenge, bool) {
	var basic *challenge
	for _, v := range vals {
		for _, c := range parseChallenges(v) {
			switch c.scheme {
			case "digest":
				alg := c.params["algorithm"]
				if alg != "" && !strings.EqualFold(alg, "MD5") {
					continue
				}
				qop := false
				for _, q := range strings.Split(c.params["qop"], ",") {
					if strings.EqualFold(strings.TrimSpace(q), "auth") {
						qop = true
					}
				}
				return challenge{
					digest:    true,
					realm:     c.params["realm"],
					nonce:     c.params["nonce"],
					opaque:    c.params["opaque"],
					algorithm: alg,
					qop:       qop,
					stale:     strings.EqualFold(c.params["stale"], "true"),
				}, true
			case "basic":
				if basic == nil {
					basic = &challenge{realm: c.params["realm"]}
				}
			}
		}
	}
	if basic != nil {
		return *basic, true
	}
	return challenge{}, false
}

type rawChallenge struct {
	scheme string
	params map[string]string
}

// parseChallenges parses a WWW-Authenticate value, which may hold several
// challenges: `Basic realm="x", Digest realm="x", nonce="y"`.
func parseChallenges(v string) []rawChallenge {
	var out []rawChallenge
	cur := -1
	i := 0
	n := len(v)
	isSep := func(c byte) bool { return c == ' ' || c == '\t' || c == ',' }
	token := func() string {
		st := i
		for i < n && !isSep(v[i]) && v[i] != '=' && v[i] != '"' {
			i++
		}
		return v[st:i]
	}
	skipWS := func() {
		for i < n && (v[i] == ' ' || v[i] == '\t') {
			i++
		}
	}
	quoted := func() string {
		i++ // opening quote
		var b strings.Builder
		for i < n && v[i] != '"' {
			if v[i] == '\\' && i+1 < n {
				i++
			}
			b.WriteByte(v[i])
			i++
		}
		if i < n {
			i++ // closing quote
		}
		return b.String()
	}
	for i < n {
		for i < n && isSep(v[i]) {
			i++
		}
		if i >= n {
			break
		}
		tok := token()
		if tok == "" {
			i++ // stray character
			continue
		}
		skipWS()
		if i < n && v[i] == '=' {
			i++
			skipWS()
			var val string
			if i < n && v[i] == '"' {
				val = quoted()
			} else {
				st := i
				for i < n && !isSep(v[i]) {
					i++
				}
				val = v[st:i]
			}
			if cur >= 0 {
				out[cur].params[strings.ToLower(tok)] = val
			}
			continue
		}
		out = append(out, rawChallenge{scheme: strings.ToLower(tok), params: map[string]string{}})
		cur = len(out) - 1
	}
	return out
}
