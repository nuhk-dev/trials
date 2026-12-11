package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHappyAllAlgs(t *testing.T) {
	cases := []struct {
		alg  string
		kid  string
		jwk  func(t *testing.T, kid string) map[string]interface{}
		priv func(t *testing.T) interface{}
	}{
		{"ES256", "e1", func(t *testing.T, kid string) map[string]interface{} { return jwkEC(ecKey(t), kid) }, func(t *testing.T) interface{} { return ecKey(t) }},
		{"RS256", "r1", func(t *testing.T, kid string) map[string]interface{} { return jwkRSA(rsaKey(t), kid) }, func(t *testing.T) interface{} { return rsaKey(t) }},
		{"EdDSA", "o1", func(t *testing.T, kid string) map[string]interface{} { return jwkEd(edPub(t), kid) }, func(t *testing.T) interface{} { return edKey(t) }},
	}
	for _, c := range cases {
		t.Run(c.alg, func(t *testing.T) {
			e := setup(t)
			now := time.Now().Unix()
			e.setClock(now)
			e.ks.setKeys(c.jwk(t, c.kid))
			waitKid(t, e, c.kid)
			tok := signToken(t, c.alg, c.priv(t), headerOf(c.kid, c.alg), claimsJSON(t, claimsAt(now)))
			st, body := e.check(tok, "view", "cam1")
			if st != 200 || body != `{"sub":"alice"}` {
				t.Fatalf("got %d %s", st, body)
			}
		})
	}
}

func TestGrantMatching(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	e.setClock(now)
	installES(t, e, "k1")
	mk := func(grants ...map[string]interface{}) string {
		c := claimsAt(now)
		g := make([]interface{}, len(grants))
		for i, gr := range grants {
			g[i] = gr
		}
		c["grants"] = g
		return signToken(t, "ES256", ecKey(t), headerOf("k1", "ES256"), claimsJSON(t, c))
	}
	tok := mk(map[string]interface{}{"action": "view", "camera": "cam1"})
	if st, _ := e.check(tok, "view", "cam1"); st != 200 {
		t.Fatalf("exact match: %d", st)
	}
	if st, _ := e.check(tok, "view", "cam2"); st != 403 {
		t.Fatalf("other camera: %d", st)
	}
	if st, _ := e.check(tok, "pan", "cam1"); st != 403 {
		t.Fatalf("other action: %d", st)
	}
	wild := mk(map[string]interface{}{"action": "view", "camera": "*"})
	if st, _ := e.check(wild, "view", "anything"); st != 200 {
		t.Fatalf("wildcard camera: %d", st)
	}
	empty := mk()
	if st, _ := e.check(empty, "view", "cam1"); st != 403 {
		t.Fatalf("empty grants: %d", st)
	}
	// second grant matches
	two := mk(
		map[string]interface{}{"action": "pan", "camera": "cam9"},
		map[string]interface{}{"action": "view", "camera": "cam1"},
	)
	if st, _ := e.check(two, "view", "cam1"); st != 200 {
		t.Fatalf("second grant: %d", st)
	}
}

func TestGrantStructureInvalid(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	e.setClock(now)
	installES(t, e, "k1")
	cases := map[string]interface{}{
		"missing":          nil,
		"not array":        "nope",
		"element not obj":  []interface{}{"x"},
		"three members":    []interface{}{map[string]interface{}{"action": "view", "camera": "cam1", "extra": 1}},
		"one member":       []interface{}{map[string]interface{}{"action": "view"}},
		"non-string value": []interface{}{map[string]interface{}{"action": "view", "camera": 5}},
	}
	for name, val := range cases {
		t.Run(name, func(t *testing.T) {
			c := claimsAt(now)
			if val != nil {
				c["grants"] = val
			} else {
				delete(c, "grants")
			}
			tok := signToken(t, "ES256", ecKey(t), headerOf("k1", "ES256"), claimsJSON(t, c))
			if st, _ := e.check(tok, "view", "cam1"); st != 401 {
				t.Fatalf("got %d, want 401", st)
			}
		})
	}
}

func TestClaimsInvalid(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	e.setClock(now)
	installES(t, e, "k1")
	check401 := func(t *testing.T, c map[string]interface{}) {
		t.Helper()
		tok := signToken(t, "ES256", ecKey(t), headerOf("k1", "ES256"), claimsJSON(t, c))
		if st, _ := e.check(tok, "view", "cam1"); st != 401 {
			t.Fatalf("got %d, want 401", st)
		}
	}
	c := claimsAt(now)
	delete(c, "iss")
	t.Run("missing iss", func(t *testing.T) { check401(t, c) })

	c = claimsAt(now)
	delete(c, "aud")
	t.Run("missing aud", func(t *testing.T) { check401(t, c) })

	c = claimsAt(now)
	c["sub"] = ""
	t.Run("empty sub", func(t *testing.T) { check401(t, c) })

	c = claimsAt(now)
	delete(c, "sub")
	t.Run("missing sub", func(t *testing.T) { check401(t, c) })

	c = claimsAt(now)
	delete(c, "exp")
	t.Run("missing exp", func(t *testing.T) { check401(t, c) })

	c = claimsAt(now)
	delete(c, "iat")
	t.Run("missing iat", func(t *testing.T) { check401(t, c) })

	c = claimsAt(now)
	c["nbf"] = "soon"
	t.Run("nbf string", func(t *testing.T) { check401(t, c) })

	c = claimsAt(now)
	c["exp"] = json.Number("-5")
	t.Run("negative exp", func(t *testing.T) { check401(t, c) })

	c = claimsAt(now)
	c["iat"] = json.Number("1e999")
	t.Run("infinite iat", func(t *testing.T) { check401(t, c) })

	c = claimsAt(now)
	c["aud"] = "other"
	t.Run("aud mismatch", func(t *testing.T) { check401(t, c) })

	c = claimsAt(now)
	c["aud"] = []interface{}{"a", "b"}
	t.Run("aud array without", func(t *testing.T) { check401(t, c) })

	c = claimsAt(now)
	c["aud"] = []interface{}{tAud, 5}
	t.Run("aud array non-string", func(t *testing.T) { check401(t, c) })

	c = claimsAt(now)
	c["aud"] = 7
	t.Run("aud number", func(t *testing.T) { check401(t, c) })

	c = claimsAt(now)
	c["iss"] = strings.ToUpper(tIss)
	t.Run("iss wrong case", func(t *testing.T) { check401(t, c) })
}

func TestAudArrayWith(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	e.setClock(now)
	installES(t, e, "k1")
	c := claimsAt(now)
	c["aud"] = []interface{}{"x", tAud, "y"}
	tok := signToken(t, "ES256", ecKey(t), headerOf("k1", "ES256"), claimsJSON(t, c))
	if st, _ := e.check(tok, "view", "cam1"); st != 200 {
		t.Fatalf("got %d, want 200", st)
	}
}

func TestTimeRules(t *testing.T) {
	e := setup(t)
	const T = 1_800_000_000
	e.setClock(T)
	installES(t, e, "k1")
	cases := []struct {
		name  string
		iat   string
		exp   string
		nbf   string
		want  int
	}{
		{"inside window", fmt.Sprint(T - 100), fmt.Sprint(T + 100), "", 200},
		{"exp -29 still ok", fmt.Sprint(T - 100), fmt.Sprint(T - 29), "", 200},
		{"exp -30 refused", fmt.Sprint(T - 100), fmt.Sprint(T - 30), "", 401},
		{"nbf +30 ok", fmt.Sprint(T - 100), fmt.Sprint(T + 100), fmt.Sprint(T + 30), 200},
		{"nbf +31 refused", fmt.Sprint(T - 100), fmt.Sprint(T + 100), fmt.Sprint(T + 31), 401},
		{"iat +30 ok", fmt.Sprint(T + 30), fmt.Sprint(T + 100), "", 200},
		{"iat +31 refused", fmt.Sprint(T + 31), fmt.Sprint(T + 100), "", 401},
		{"exp iat+3600 ok", fmt.Sprint(T - 100), fmt.Sprint(T - 100 + 3600), "", 200},
		{"exp iat+3601 refused", fmt.Sprint(T - 100), fmt.Sprint(T - 100 + 3601), "", 401},
		{"fractional numbers ok", fmt.Sprint(T - 100), fmt.Sprint(T+29.5), "", 200},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cl := claimsAt(T)
			cl["iat"] = json.Number(c.iat)
			cl["exp"] = json.Number(c.exp)
			if c.nbf != "" {
				cl["nbf"] = json.Number(c.nbf)
			}
			tok := signToken(t, "ES256", ecKey(t), headerOf("k1", "ES256"), claimsJSON(t, cl))
			if st, _ := e.check(tok, "view", "cam1"); st != c.want {
				t.Fatalf("got %d, want %d", st, c.want)
			}
		})
	}
}

func TestHeaderRules(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	e.setClock(now)
	installES(t, e, "k1")
	payload := claimsJSON(t, claimsAt(now))
	sign := func(header string) string { return signToken(t, "ES256", ecKey(t), header, payload) }
	cases := []struct {
		name   string
		header string
		want   int
	}{
		{"alg HS256", `{"alg":"HS256","typ":"at+jwt","kid":"k1"}`, 401},
		{"alg none", `{"alg":"none","typ":"at+jwt","kid":"k1"}`, 401},
		{"alg lowercase", `{"alg":"es256","typ":"at+jwt","kid":"k1"}`, 401},
		{"alg missing", `{"typ":"at+jwt","kid":"k1"}`, 401},
		{"typ missing", `{"alg":"ES256","kid":"k1"}`, 401},
		{"typ jwt", `{"alg":"ES256","typ":"jwt","kid":"k1"}`, 401},
		{"typ upper", `{"alg":"ES256","typ":"AT+JWT","kid":"k1"}`, 200},
		{"typ mixed", `{"alg":"ES256","typ":"At+Jwt","kid":"k1"}`, 200},
		{"kid missing", `{"alg":"ES256","typ":"at+jwt"}`, 401},
		{"kid empty", `{"alg":"ES256","typ":"at+jwt","kid":""}`, 401},
		{"kid number", `{"alg":"ES256","typ":"at+jwt","kid":7}`, 401},
		{"crit present", `{"alg":"ES256","typ":"at+jwt","kid":"k1","crit":["b64"]}`, 401},
		{"jwk present", `{"alg":"ES256","typ":"at+jwt","kid":"k1","jwk":{}}`, 200},
		{"jku present", `{"alg":"ES256","typ":"at+jwt","kid":"k1","jku":"http://x/j"}`, 200},
		{"x5c present", `{"alg":"ES256","typ":"at+jwt","kid":"k1","x5c":["AA"]}`, 200},
		{"x5u present", `{"alg":"ES256","typ":"at+jwt","kid":"k1","x5u":"http://x"}`, 200},
		{"unknown member ok", `{"alg":"ES256","typ":"at+jwt","kid":"k1","cty":"x"}`, 200},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if st, _ := e.check(sign(c.header), "view", "cam1"); st != c.want {
				t.Fatalf("got %d, want %d", st, c.want)
			}
		})
	}
}

// TestHeaderKeyMaterialNeverUsed mirrors the security rule: tokens carrying
// their own key material (jwk/jku/x5u/x5c) must be refused when the signature
// does not match the real key set, no URL from a token is ever fetched, and a
// correctly signed token that merely carries such a header still gets 200.
func TestHeaderKeyMaterialNeverUsed(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	e.setClock(now)
	installES(t, e, "e1")
	payload := claimsJSON(t, claimsAt(now))

	ev := jwkEC(otherECKey(t), "e1") // attacker's own P-256 key
	evb, err := json.Marshal(ev)
	must(t, err)
	evil := e.ksURL + "/evil"

	attackerHeaders := map[string]string{
		"jwk":        `{"alg":"ES256","typ":"at+jwt","kid":"e1","jwk":` + string(evb) + `}`,
		"jku":        `{"alg":"ES256","typ":"at+jwt","kid":"e1","jku":"` + evil + `"}`,
		"jku kid2":   `{"alg":"ES256","typ":"at+jwt","kid":"evil","jku":"` + evil + `"}`,
		"x5u":        `{"alg":"ES256","typ":"at+jwt","kid":"e1","x5u":"` + evil + `"}`,
		"x5c":        `{"alg":"ES256","typ":"at+jwt","kid":"e1","x5c":["MIIB"]}`,
		"all three":  `{"alg":"ES256","typ":"at+jwt","kid":"e1","jwk":` + string(evb) + `,"jku":"` + evil + `","x5u":"` + evil + `","x5c":["MIIB"]}`,
	}
	for name, header := range attackerHeaders {
		t.Run("attacker/"+name, func(t *testing.T) {
			tok := signToken(t, "ES256", otherECKey(t), header, payload)
			if st, _ := e.check(tok, "view", "cam1"); st != 401 {
				t.Fatalf("got %d, want 401", st)
			}
		})
	}

	t.Run("ignored when the signature is right", func(t *testing.T) {
		header := `{"alg":"ES256","typ":"at+jwt","kid":"e1","jwk":` + string(evb) + `}`
		tok := signToken(t, "ES256", ecKey(t), header, payload) // real key signs
		if st, _ := e.check(tok, "view", "cam1"); st != 200 {
			t.Fatalf("got %d, want 200", st)
		}
	})

	time.Sleep(600 * time.Millisecond)
	if p := e.ks.foreignPaths(); len(p) > 0 {
		t.Fatalf("key server was asked for token URLs: %v", p)
	}
}

func TestTokenFormat(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	e.setClock(now)
	installES(t, e, "k1")
	good := signToken(t, "ES256", ecKey(t), headerOf("k1", "ES256"), claimsJSON(t, claimsAt(now)))
	parts := strings.Split(good, ".")

	t.Run("two parts", func(t *testing.T) {
		if st, _ := e.check(parts[0]+"."+parts[1], "view", "cam1"); st != 401 {
			t.Fatalf("got %d", st)
		}
	})
	t.Run("four parts", func(t *testing.T) {
		if st, _ := e.check(good+".AA", "view", "cam1"); st != 401 {
			t.Fatalf("got %d", st)
		}
	})
	t.Run("empty token", func(t *testing.T) {
		if st, _ := e.check("", "view", "cam1"); st != 401 {
			t.Fatalf("got %d", st)
		}
	})
	t.Run("empty sig part", func(t *testing.T) {
		if st, _ := e.check(parts[0]+"."+parts[1]+".", "view", "cam1"); st != 401 {
			t.Fatalf("got %d", st)
		}
	})
	t.Run("too long", func(t *testing.T) {
		long := good + strings.Repeat("A", 8192)
		if st, _ := e.check(long, "view", "cam1"); st != 401 {
			t.Fatalf("got %d", st)
		}
	})
	t.Run("padded base64", func(t *testing.T) {
		enc := base64.URLEncoding.EncodeToString([]byte(headerOf("k1", "ES256")))
		tok := enc + "." + parts[1] + "." + parts[2]
		if st, _ := e.check(tok, "view", "cam1"); st != 401 {
			t.Fatalf("got %d", st)
		}
	})
	t.Run("non-canonical unused bits", func(t *testing.T) {
		sig := parts[2]
		last := sig[len(sig)-1]
		alpha := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		idx := strings.IndexByte(alpha, last)
		found := false
		for d := 1; d < len(alpha); d++ {
			cand := alpha[(idx+d)%len(alpha)]
			mod := sig[:len(sig)-1] + string(cand)
			if mod != sig && decodeB64Equal(sig, mod) {
				tok := parts[0] + "." + parts[1] + "." + mod
				if st, _ := e.check(tok, "view", "cam1"); st != 401 {
					t.Fatalf("non-canonical sig accepted: %d", st)
				}
				found = true
				break
			}
		}
		if !found {
			t.Skip("no non-canonical spelling available for this signature length")
		}
	})
	t.Run("header not json", func(t *testing.T) {
		tok := b64([]byte("not json")) + "." + parts[1] + "." + parts[2]
		if st, _ := e.check(tok, "view", "cam1"); st != 401 {
			t.Fatalf("got %d", st)
		}
	})
	t.Run("header not object", func(t *testing.T) {
		tok := b64([]byte("[1,2]")) + "." + parts[1] + "." + parts[2]
		if st, _ := e.check(tok, "view", "cam1"); st != 401 {
			t.Fatalf("got %d", st)
		}
	})
	t.Run("payload not object", func(t *testing.T) {
		tok := parts[0] + "." + b64([]byte(`"sub"`)) + "." + parts[2]
		if st, _ := e.check(tok, "view", "cam1"); st != 401 {
			t.Fatalf("got %d", st)
		}
	})
	t.Run("payload duplicate names", func(t *testing.T) {
		raw := `{"iss":"` + tIss + `","iss":"` + tIss + `","aud":"` + tAud + `"}`
		tok := parts[0] + "." + b64([]byte(raw)) + "." + parts[2]
		if st, _ := e.check(tok, "view", "cam1"); st != 401 {
			t.Fatalf("got %d", st)
		}
	})
	t.Run("invalid utf-8 payload", func(t *testing.T) {
		raw := []byte(`{"pad":"a` + "\xff\xfe" + `b"}`)
		tok := parts[0] + "." + b64(raw) + "." + parts[2]
		if st, _ := e.check(tok, "view", "cam1"); st != 401 {
			t.Fatalf("got %d", st)
		}
	})
	t.Run("signature from another key", func(t *testing.T) {
		tok := signToken(t, "ES256", otherECKey(t), headerOf("k1", "ES256"), claimsJSON(t, claimsAt(now)))
		if st, _ := e.check(tok, "view", "cam1"); st != 401 {
			t.Fatalf("got %d", st)
		}
	})
}

func decodeB64Equal(a, b string) bool {
	da, ea := decodeB64(a)
	db, eb := decodeB64(b)
	return ea && eb && string(da) == string(db)
}

func TestKeyRules(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	e.setClock(now)
	base := claimsJSON(t, claimsAt(now))

	t.Run("use enc key unusable", func(t *testing.T) {
		k := jwkEC(ecKey(t), "u1")
		k["use"] = "enc"
		e.ks.setKeys(k)
		refreshNow(t, e)
		waitForNoKid(t, e, "u1")
		tok := signToken(t, "ES256", ecKey(t), headerOf("u1", "ES256"), base)
		if st, _ := e.check(tok, "view", "cam1"); st != 401 {
			t.Fatalf("got %d", st)
		}
	})
	t.Run("key alg mismatch", func(t *testing.T) {
		e.ks.setKeys(jwkRSA(rsaKey(t), "m1"))
		refreshNow(t, e)
		waitKid(t, e, "m1")
		tok := signToken(t, "ES256", ecKey(t), headerOf("m1", "ES256"), base)
		if st, _ := e.check(tok, "view", "cam1"); st != 401 {
			t.Fatalf("got %d", st)
		}
	})
	t.Run("key alg match", func(t *testing.T) {
		k := jwkEC(ecKey(t), "m2")
		k["alg"] = "ES256"
		e.ks.setKeys(k)
		refreshNow(t, e)
		waitKid(t, e, "m2")
		tok := signToken(t, "ES256", ecKey(t), headerOf("m2", "ES256"), base)
		if st, _ := e.check(tok, "view", "cam1"); st != 200 {
			t.Fatalf("got %d", st)
		}
	})
	t.Run("use missing ok", func(t *testing.T) {
		k := jwkEC(ecKey(t), "m3")
		delete(k, "use")
		e.ks.setKeys(k)
		refreshNow(t, e)
		waitKid(t, e, "m3")
		tok := signToken(t, "ES256", ecKey(t), headerOf("m3", "ES256"), base)
		if st, _ := e.check(tok, "view", "cam1"); st != 200 {
			t.Fatalf("got %d", st)
		}
	})
	t.Run("small RSA key", func(t *testing.T) {
		small, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		e.ks.setKeys(jwkRSA(small, "s1"))
		refreshNow(t, e)
		waitForNoKid(t, e, "s1")
		tok := signToken(t, "RS256", small, headerOf("s1", "RS256"), base)
		if st, _ := e.check(tok, "view", "cam1"); st != 401 {
			t.Fatalf("got %d", st)
		}
	})
	t.Run("EC off P-256", func(t *testing.T) {
		k := jwkEC(ecKey(t), "p1")
		k["crv"] = "P-384"
		e.ks.setKeys(k)
		refreshNow(t, e)
		waitForNoKid(t, e, "p1")
		tok := signToken(t, "ES256", ecKey(t), headerOf("p1", "ES256"), base)
		if st, _ := e.check(tok, "view", "cam1"); st != 401 {
			t.Fatalf("got %d", st)
		}
	})
	t.Run("bad x skipped, others work", func(t *testing.T) {
		bad := jwkEC(ecKey(t), "bad")
		bad["x"] = "!!!!"
		e.ks.setKeys(bad, jwkEC(ecKey(t), "good"))
		refreshNow(t, e)
		waitKid(t, e, "good")
		tok := signToken(t, "ES256", ecKey(t), headerOf("good", "ES256"), base)
		if st, _ := e.check(tok, "view", "cam1"); st != 200 {
			t.Fatalf("good key with a broken sibling: %d", st)
		}
		tokBad := signToken(t, "ES256", ecKey(t), headerOf("bad", "ES256"), base)
		if st, _ := e.check(tokBad, "view", "cam1"); st != 401 {
			t.Fatalf("broken key: %d", st)
		}
	})
	t.Run("two keys one kid unusable", func(t *testing.T) {
		e.ks.setKeys(jwkEC(ecKey(t), "dup"), jwkEC(otherECKey(t), "dup"))
		refreshNow(t, e)
		waitFor(t, func() bool {
			s, _ := e.cache.lookup("dup")
			return s != nil && s.poisoned
		})
		tok := signToken(t, "ES256", ecKey(t), headerOf("dup", "ES256"), base)
		if st, _ := e.check(tok, "view", "cam1"); st != 401 {
			t.Fatalf("duplicate kid: %d", st)
		}
	})
	t.Run("broken twin does not poison", func(t *testing.T) {
		bad := jwkEC(ecKey(t), "twin")
		bad["use"] = "enc"
		e.ks.setKeys(bad, jwkEC(ecKey(t), "twin"))
		refreshNow(t, e)
		waitKid(t, e, "twin")
		tok := signToken(t, "ES256", ecKey(t), headerOf("twin", "ES256"), base)
		if st, _ := e.check(tok, "view", "cam1"); st != 200 {
			t.Fatalf("got %d", st)
		}
	})
	t.Run("EC key point off curve", func(t *testing.T) {
		k := jwkEC(ecKey(t), "off")
		k["y"] = b64(make([]byte, 32))
		e.ks.setKeys(k)
		refreshNow(t, e)
		waitForNoKid(t, e, "off")
		tok := signToken(t, "ES256", ecKey(t), headerOf("off", "ES256"), base)
		if st, _ := e.check(tok, "view", "cam1"); st != 401 {
			t.Fatalf("got %d", st)
		}
	})
}

func waitForNoKid(t *testing.T, e *testEnv, kid string) {
	t.Helper()
	waitFor(t, func() bool {
		s, _ := e.cache.lookup(kid)
		return s == nil
	})
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached in time")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestKidUnknownTriggersFetch(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	e.setClock(now)
	// The key exists on the server but has never been fetched.
	e.ks.setKeys(jwkEC(ecKey(t), "new1"))
	tok := signToken(t, "ES256", ecKey(t), headerOf("new1", "ES256"), claimsJSON(t, claimsAt(now)))
	before := e.ks.hits.Load()
	st, body := e.check(tok, "view", "cam1")
	if st != 200 || body != `{"sub":"alice"}` {
		t.Fatalf("check waited for fetch: got %d %s", st, body)
	}
	if e.ks.hits.Load() <= before {
		t.Fatal("unknown kid did not trigger a fetch")
	}
}

func TestKidUnknownStaysUnknown(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	e.setClock(now)
	tok := signToken(t, "ES256", ecKey(t), headerOf("ghost", "ES256"), claimsJSON(t, claimsAt(now)))
	if st, _ := e.check(tok, "view", "cam1"); st != 401 {
		t.Fatalf("got %d, want 401", st)
	}
}

func TestUnknownKidFetchRateLimit(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	e.setClock(now)
	tok := signToken(t, "ES256", ecKey(t), headerOf("ghost", "ES256"), claimsJSON(t, claimsAt(now)))
	before := e.ks.hits.Load()
	start := time.Now()
	for i := 0; i < 5; i++ {
		if st, _ := e.h.evaluate(tok, "view", "cam1", float64(now)); st != 401 {
			t.Fatalf("got %d, want 401", st)
		}
	}
	elapsed := time.Since(start)
	fetches := e.ks.hits.Load() - before
	rate := float64(fetches) / elapsed.Seconds()
	t.Logf("unknown-kid fetches: %d in %.2fs (%.2f/s)", fetches, elapsed.Seconds(), rate)
	if rate > 1.5 {
		t.Fatalf("unknown-kid fetch rate %.2f/s exceeds one per second", rate)
	}
}

func TestStaleSetIs503(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	e.setClock(now)
	installES(t, e, "k1")
	tok := signToken(t, "ES256", ecKey(t), headerOf("k1", "ES256"), claimsJSON(t, claimsAt(now)))
	if st, _ := e.check(tok, "view", "cam1"); st != 200 {
		t.Fatalf("warmup: %d", st)
	}
	// Force the last good fetch into the past beyond 20s.
	e.cache.mu.Lock()
	e.cache.lastGood = time.Now().Add(-21 * time.Second)
	e.cache.mu.Unlock()
	if st, body := e.check(tok, "view", "cam1"); st != 503 || body != "{}" {
		t.Fatalf("stale set: got %d %s", st, body)
	}
	// Even a malformed token gets 503 while the set is stale.
	if st, _ := e.check("junk", "view", "cam1"); st != 503 {
		t.Fatalf("stale set junk: %d", st)
	}
	// A new good fetch revives checks.
	refreshNow(t, e)
	if st, _ := e.check(tok, "view", "cam1"); st != 200 {
		t.Fatal("checks not revived after a good fetch")
	}
}

func TestKeyServerDownKeepsLastGood(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	e.setClock(now)
	installES(t, e, "k1")
	tok := signToken(t, "ES256", ecKey(t), headerOf("k1", "ES256"), claimsJSON(t, claimsAt(now)))
	e.ks.setCode(500)
	refreshNow(t, e)
	refreshNow(t, e) // at least one fetch attempt definitely saw the 500
	if st, _ := e.check(tok, "view", "cam1"); st != 200 {
		t.Fatalf("after failed fetches: %d", st)
	}
}

func TestInvalidKeySetKeepsLastGood(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	e.setClock(now)
	installES(t, e, "k1")
	tok := signToken(t, "ES256", ecKey(t), headerOf("k1", "ES256"), claimsJSON(t, claimsAt(now)))

	// Oversized but otherwise valid body: rejected on size.
	pad := strings.Repeat("a", maxJWKSSize)
	core := jwksBlob(jwkEC(ecKey(t), "k1"))
	big := append(append(core[:len(core)-1], []byte(`,"pad":"`)...), []byte(pad)...)
	big = append(big, []byte(`"}`)...)
	e.ks.setBlob(big)
	refreshNow(t, e)
	refreshNow(t, e)
	if st, _ := e.check(tok, "view", "cam1"); st != 200 {
		t.Fatalf("after oversized body: %d", st)
	}

	// Not a key set at all.
	e.ks.setBlob([]byte(`{"nope":1}`))
	refreshNow(t, e)
	refreshNow(t, e)
	if st, _ := e.check(tok, "view", "cam1"); st != 200 {
		t.Fatalf("after invalid body: %d", st)
	}
}

func TestKeyRemovedRefusedWithin6s(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	e.setClock(now)
	installES(t, e, "k1")
	tok := signToken(t, "ES256", ecKey(t), headerOf("k1", "ES256"), claimsJSON(t, claimsAt(now)))
	if st, _ := e.check(tok, "view", "cam1"); st != 200 {
		t.Fatalf("warmup: %d", st)
	}
	e.ks.setKeys() // key disappears
	start := time.Now()
	deadline := start.Add(10 * time.Second)
	for {
		st, _ := e.check(tok, "view", "cam1")
		if st == 401 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("removed key still not refused after %.1fs", time.Since(start).Seconds())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if el := time.Since(start); el > 6*time.Second {
		t.Fatalf("refused only after %.2fs, want within 6s", el.Seconds())
	}
}

func TestSlowKeyServerDoesNotHoldChecks(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	e.setClock(now)
	installES(t, e, "k1")
	tok := signToken(t, "ES256", ecKey(t), headerOf("k1", "ES256"), claimsJSON(t, claimsAt(now)))
	e.ks.setDelay(1500 * time.Millisecond)
	start := time.Now()
	st, _ := e.check(tok, "view", "cam1")
	el := time.Since(start)
	if st != 200 {
		t.Fatalf("status %d", st)
	}
	if el > 800*time.Millisecond {
		t.Fatalf("known-kid check took %.2fs with a hanging key server", el.Seconds())
	}
}

func TestRoutesAndBodies(t *testing.T) {
	e := setup(t)
	methods := []string{"GET", "PUT", "DELETE", "HEAD"}
	for _, m := range methods {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(m, "/check", nil)
		e.h.ServeHTTP(rec, req)
		if rec.Code != 405 {
			t.Errorf("%s /check: got %d, want 405", m, rec.Code)
		}
		if rec.Header().Get("Allow") != "POST" {
			t.Errorf("%s /check: missing Allow header", m)
		}
	}
	for _, p := range []string{"/", "/jwks", "/check/extra", "/Check"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", p, nil)
		e.h.ServeHTTP(rec, req)
		if rec.Code != 404 {
			t.Errorf("POST %s: got %d, want 404", p, rec.Code)
		}
	}
	badBodies := []string{
		"", "null", "[]", "{}", `{"token":"a"}`,
		`{"token":"a","action":"b"}`,
		`{"token":"a","action":"b","camera":"c","extra":"d"}`,
		`{"token":1,"action":"b","camera":"c"}`,
		`{"token":null,"action":"b","camera":"c"}`,
		`{"token":"a","action":"b","camera":"c","token":"z"}`,
		"not json", "{",
	}
	for _, b := range badBodies {
		if st, _ := e.post(b); st != 400 {
			t.Errorf("body %q: got %d, want 400", b, st)
		}
	}
}

// TestStandardClientRequest talks to the service over a real TCP listener with
// a body written exactly as Python's json.dumps produces it (spaces after ':'
// and ','), and ordinary client headers.
func TestStandardClientRequest(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	e.setClock(now)
	installES(t, e, "k1")
	tok := signToken(t, "ES256", ecKey(t), headerOf("k1", "ES256"), claimsJSON(t, claimsAt(now)))

	srv := httptest.NewServer(e.h)
	defer srv.Close()

	// json.dumps({"token": tok, "action": "view", "camera": "cam1"}) in Python
	// writes exactly this: a space after every ':' and ','.
	body := fmt.Sprintf(`{"token": "%s", "action": "view", "camera": "cam1"}`, tok)
	resp, err := http.Post(srv.URL+"/check", "application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("python-style body: got %d", resp.StatusCode)
	}
	var out map[string]interface{}
	must(t, json.NewDecoder(resp.Body).Decode(&out))
	if out["sub"] != "alice" {
		t.Fatalf("body: %v", out)
	}

	// same style, no camera match -> 403; bad token -> 401
	body = fmt.Sprintf(`{"token": "%s", "action": "view", "camera": "other"}`, tok)
	resp, err = http.Post(srv.URL+"/check", "application/json", bytes.NewReader([]byte(body)))
	must(t, err)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("no grant: got %d, want 403", resp.StatusCode)
	}
	body = `{"token": "not.a.jwt", "action": "view", "camera": "cam1"}`
	resp, err = http.Post(srv.URL+"/check", "application/json", bytes.NewReader([]byte(body)))
	must(t, err)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("bad token: got %d, want 401", resp.StatusCode)
	}
}

func TestClockFile(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	installES(t, e, "k1")
	tok := signToken(t, "ES256", ecKey(t), headerOf("k1", "ES256"), claimsJSON(t, claimsAt(now)))
	if st, _ := e.check(tok, "view", "cam1"); st != 200 {
		t.Fatalf("baseline: %d", st)
	}
	for _, v := range []string{"abc", "12.5", "", " ", "1 2", "0x10"} {
		if err := os.WriteFile(e.clock, []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
		if st, body := e.check(tok, "view", "cam1"); st != 503 || body != "{}" {
			t.Errorf("clock %q: got %d %s", v, st, body)
		}
	}
	if err := os.Remove(e.clock); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.check(tok, "view", "cam1"); st != 503 {
		t.Errorf("missing clock: %d", st)
	}
	// whitespace around a whole number is fine
	if err := os.WriteFile(e.clock, []byte("  "+fmt.Sprint(now)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.check(tok, "view", "cam1"); st != 200 {
		t.Errorf("padded clock: %d", st)
	}
}

func TestThroughput(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	e.setClock(now)
	installES(t, e, "k1")
	tok := signToken(t, "ES256", ecKey(t), headerOf("k1", "ES256"), claimsJSON(t, claimsAt(now)))
	body, _ := json.Marshal(map[string]string{"token": tok, "action": "view", "camera": "cam1"})

	srv := httptest.NewServer(e.h)
	defer srv.Close()

	const clients = 16
	var ok, other atomic.Int64
	deadline := time.Now().Add(2 * time.Second)
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(deadline) {
				resp, err := http.Post(srv.URL+"/check", "application/json", bytes.NewReader(body))
				if err != nil {
					other.Add(1)
					continue
				}
				resp.Body.Close()
				if resp.StatusCode == 200 {
					ok.Add(1)
				} else {
					other.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	rate := float64(ok.Load()) / elapsed
	t.Logf("%d ok checks in %.2fs = %.0f/s", ok.Load(), elapsed, rate)
	if other.Load() > 0 {
		t.Errorf("%d non-200 responses", other.Load())
	}
	if rate < 300 {
		t.Fatalf("throughput %.0f/s is below 300/s", rate)
	}
}

func TestStartsAndServesWhileKeyServerDown(t *testing.T) {
	// A cache pointed at a closed server must stay 503 but never block.
	ks := &keyServer{}
	ks.setCode(503)
	ksSrv := httptest.NewServer(ks.handler())
	clock := filepath.Join(t.TempDir(), "clock")
	e := &testEnv{ks: ks, clock: clock}
	e.setClock(time.Now().Unix())
	cache := newCache(ksSrv.URL)
	go cache.run()
	t.Cleanup(cache.close)
	e.h = &server{cfg: config{Issuer: tIss, Audience: tAud, JWKSURL: ksSrv.URL, ClockFile: clock}, cache: cache}
	srv := httptest.NewServer(e.h)
	defer srv.Close()
	body := []byte(`{"token":"x","action":"a","camera":"c"}`)
	start := time.Now()
	resp, err := http.Post(srv.URL+"/check", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 503 {
		t.Fatalf("never-fetched key set: %d", resp.StatusCode)
	}
	if time.Since(start) > time.Second {
		t.Fatal("first check blocked too long")
	}
}
