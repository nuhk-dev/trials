package main

import (
	"encoding/base64"
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// sdpInfo is what we need from a DESCRIBE body.
type sdpInfo struct {
	pt        int      // H264/90000 payload type of the chosen media
	control   string   // media control URL, resolved
	aggregate string   // aggregate (session) control URL, resolved
	sprop     [][]byte // parameter sets from a=fmtp sprop-parameter-sets (SPS, PPS, ...)
}

// h264Encs lists accepted encodings (case-insensitive name, clock 90000).
func parseSDP(body []byte, descURL, contentBase, contentLoc string) (*sdpInfo, error) {
	// base = Content-Base, else Content-Location, else the described URL
	var base *url.URL
	for _, s := range []string{contentBase, contentLoc, descURL} {
		if s == "" {
			continue
		}
		b, e := url.Parse(strings.TrimSuffix(strings.TrimSpace(s), "*"))
		if e == nil {
			base = b
			break
		}
	}
	if base == nil {
		return nil, errors.New("no usable base URL")
	}

	var info sdpInfo
	lines := strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n")

	// session-level a=control (before the first m=)
	for _, l := range lines {
		if strings.HasPrefix(l, "m=") {
			break
		}
		if v, ok := attrVal(l, "control"); ok {
			info.aggregate = resolveURL(base, v)
		}
	}
	if info.aggregate == "" {
		info.aggregate = descURL
	}

	// media sections
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if !strings.HasPrefix(l, "m=") {
			continue
		}
		fields := strings.Fields(l)
		if len(fields) < 4 || strings.TrimPrefix(fields[0], "m=") != "video" {
			continue
		}
		var pts []int
		for _, f := range fields[3:] {
			n, e := strconv.Atoi(f)
			if e == nil {
				pts = append(pts, n)
			}
		}
		rtpmap := map[string]string{}
		var ctl string
		var fmtp string
		j := i + 1
		for ; j < len(lines); j++ {
			l2 := lines[j]
			if strings.HasPrefix(l2, "m=") {
				break
			}
			if v, ok := attrVal(l2, "rtpmap"); ok {
				n, v2, found := strings.Cut(v, " ")
				if found {
					rtpmap[n] = strings.TrimSpace(v2)
				}
			}
			if v, ok := attrVal(l2, "control"); ok {
				ctl = v
			}
			if v, ok := attrVal(l2, "fmtp"); ok {
				_, v2, _ := strings.Cut(v, " ")
				fmtp = strings.TrimSpace(v2)
			}
		}
		i = j - 1

		for _, p := range pts {
			enc, ok := rtpmap[strconv.Itoa(p)]
			if !ok {
				continue
			}
			name, clock, _ := strings.Cut(enc, "/")
			if strings.EqualFold(name, "H264") && clock == "90000" {
				info.pt = p
				if ctl == "" || ctl == "*" {
					info.control = base.String()
				} else {
					info.control = resolveURL(base, ctl)
				}
				for _, sp := range spropSets(fmtp) {
					b, e := base64.StdEncoding.DecodeString(sp)
					if e != nil {
						// some servers emit base64 without padding
						b, e = base64.RawStdEncoding.DecodeString(sp)
					}
					if e == nil && len(b) > 0 {
						info.sprop = append(info.sprop, b)
					}
				}
				return &info, nil
			}
		}
	}
	return nil, errors.New("no H264/90000 video media in SDP")
}

// spropSets extracts the comma-separated base64 set list of
// "packetization-mode=1;sprop-parameter-sets=AAA,BBB".
func spropSets(fmtp string) []string {
	for _, p := range strings.Split(fmtp, ";") {
		k, v, found := strings.Cut(p, "=")
		if found && strings.EqualFold(strings.TrimSpace(k), "sprop-parameter-sets") && v != "" {
			var out []string
			for _, s := range strings.Split(v, ",") {
				s = strings.TrimSpace(s)
				if s != "" {
					out = append(out, s)
				}
			}
			return out
		}
	}
	return nil
}

// attrVal returns the value of an "a=<name>:<value>" line.
func attrVal(l, name string) (string, bool) {
	if !strings.HasPrefix(l, "a=") {
		return "", false
	}
	rest := l[2:]
	n, v, found := strings.Cut(rest, ":")
	if !found || !strings.EqualFold(n, name) {
		return "", false
	}
	return strings.TrimSpace(v), true
}

// resolveURL resolves an SDP control attribute against the base per RFC 3986.
// "*" means the base; an absolute URL is used as is.
func resolveURL(base *url.URL, s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "*" {
		return base.String()
	}
	u, err := url.Parse(s)
	if err != nil {
		return base.String()
	}
	if u.IsAbs() {
		return u.String()
	}
	return base.ResolveReference(u).String()
}
