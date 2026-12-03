package main

import (
	"net/url"
	"strconv"
	"strings"
)

type rtpmap struct {
	pt  int
	enc string
}

type sdpMedia struct {
	kind    string
	control string
	rtpmaps []rtpmap
	fmtp    map[int]string
}

type sdpInfo struct {
	control string
	media   []*sdpMedia
}

func parseSDP(body []byte) *sdpInfo {
	sd := &sdpInfo{}
	var cur *sdpMedia
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if len(line) < 2 || line[1] != '=' {
			continue
		}
		val := line[2:]
		switch line[0] {
		case 'm':
			f := strings.Fields(val)
			kind := ""
			if len(f) > 0 {
				kind = strings.ToLower(f[0])
			}
			cur = &sdpMedia{kind: kind, fmtp: map[int]string{}}
			sd.media = append(sd.media, cur)
		case 'a':
			name, v, _ := strings.Cut(val, ":")
			v = strings.TrimSpace(v)
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "control":
				if cur == nil {
					sd.control = v
				} else {
					cur.control = v
				}
			case "rtpmap":
				if cur == nil {
					continue
				}
				ptS, enc, ok := strings.Cut(v, " ")
				if !ok {
					continue
				}
				pt, err := strconv.Atoi(strings.TrimSpace(ptS))
				if err != nil || pt < 0 || pt > 127 {
					continue
				}
				cur.rtpmaps = append(cur.rtpmaps, rtpmap{pt: pt, enc: strings.TrimSpace(enc)})
			case "fmtp":
				if cur == nil {
					continue
				}
				ptS, params, ok := strings.Cut(v, " ")
				if !ok {
					continue
				}
				pt, err := strconv.Atoi(strings.TrimSpace(ptS))
				if err != nil {
					continue
				}
				cur.fmtp[pt] = strings.TrimSpace(params)
			}
		}
	}
	return sd
}

// findH264 returns the first video media with an H264/90000 rtpmap.
func (sd *sdpInfo) findH264() (*sdpMedia, int, string) {
	for _, m := range sd.media {
		if m.kind != "video" {
			continue
		}
		for _, r := range m.rtpmaps {
			enc := strings.ToUpper(r.enc)
			if enc == "H264/90000" || strings.HasPrefix(enc, "H264/90000/") {
				return m, r.pt, m.fmtp[r.pt]
			}
		}
	}
	return nil, 0, ""
}

// resolveURL resolves ref against base per RFC 3986.
func resolveURL(base, ref string) string {
	ref = strings.TrimSpace(ref)
	r, err := url.Parse(ref)
	if err != nil {
		return ref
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

// resolveControl resolves an a=control value: "*" (or nothing) means the base.
func resolveControl(base, control string) string {
	control = strings.TrimSpace(control)
	if control == "" || control == "*" {
		return base
	}
	return resolveURL(base, control)
}
