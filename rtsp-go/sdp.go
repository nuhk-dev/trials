package main

import (
	"encoding/base64"
	"errors"
	"net/url"
	"strconv"
	"strings"
)

type sdpMedia struct {
	pt         int
	control    string
	hasControl bool
	paramSets  [][]byte
}

type sdpInfo struct {
	sessionControl    string
	hasSessionControl bool
	media             sdpMedia
}

// parseSDP finds the first video media with a=rtpmap:<pt> H264/90000.
func parseSDP(body []byte) (*sdpInfo, error) {
	type block struct {
		kind  string
		attrs []string
	}
	info := &sdpInfo{}
	var blocks []*block
	var cur *block
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimRight(line, "\r \t")
		if len(line) < 2 || line[1] != '=' {
			continue
		}
		val := line[2:]
		switch line[0] {
		case 'm':
			f := strings.Fields(val)
			kind := ""
			if len(f) > 0 {
				kind = f[0]
			}
			cur = &block{kind: kind}
			blocks = append(blocks, cur)
		case 'a':
			if cur == nil {
				if c, ok := strings.CutPrefix(val, "control:"); ok {
					info.sessionControl = strings.TrimSpace(c)
					info.hasSessionControl = true
				}
			} else {
				cur.attrs = append(cur.attrs, val)
			}
		}
	}
	for _, b := range blocks {
		if b.kind != "video" {
			continue
		}
		pt := -1
		for _, a := range b.attrs {
			rest, ok := strings.CutPrefix(a, "rtpmap:")
			if !ok {
				continue
			}
			f := strings.Fields(rest)
			if len(f) < 2 || !strings.EqualFold(f[1], "H264/90000") {
				continue
			}
			if n, err := strconv.Atoi(f[0]); err == nil && n >= 0 && n < 128 {
				pt = n
				break
			}
		}
		if pt < 0 {
			continue
		}
		m := sdpMedia{pt: pt}
		for _, a := range b.attrs {
			if c, ok := strings.CutPrefix(a, "control:"); ok {
				m.control = strings.TrimSpace(c)
				m.hasControl = true
				continue
			}
			rest, ok := strings.CutPrefix(a, "fmtp:")
			if !ok {
				continue
			}
			rest = strings.TrimSpace(rest)
			ptStr, params, _ := strings.Cut(rest, " ")
			if n, err := strconv.Atoi(strings.TrimSpace(ptStr)); err != nil || n != pt {
				continue
			}
			for _, p := range strings.Split(params, ";") {
				k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
				if !ok || !strings.EqualFold(strings.TrimSpace(k), "sprop-parameter-sets") {
					continue
				}
				for _, s := range strings.Split(v, ",") {
					if nal := decodeB64(strings.TrimSpace(s)); len(nal) > 0 {
						m.paramSets = append(m.paramSets, nal)
					}
				}
			}
		}
		info.media = m
		return info, nil
	}
	return nil, errors.New("no H264/90000 video media in SDP")
}

func decodeB64(s string) []byte {
	if s == "" {
		return nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b
	}
	if b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "=")); err == nil {
		return b
	}
	return nil
}

// resolveURL resolves an a=control (or Content-Base) value against base:
// "*" or empty means the base, absolute URLs are used as given, anything
// else is resolved by RFC 3986.
func resolveURL(base, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || ref == "*" {
		return base
	}
	r, err := url.Parse(ref)
	if err != nil {
		return base
	}
	if r.IsAbs() {
		return ref
	}
	b, err := url.Parse(base)
	if err != nil {
		return ref
	}
	return b.ResolveReference(r).String()
}
