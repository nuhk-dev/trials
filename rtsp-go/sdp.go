package main

import (
	"encoding/base64"
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// sdpMedia is the chosen H264 video media of an SDP.
type sdpMedia struct {
	control  string // media-level control URL, resolved
	agg      string // aggregate control URL for PLAY/keepalive, resolved
	pt       int
	spropSPS []byte
	spropPPS []byte
}

// resolveURL resolves an SDP control attribute against the base URL.
// "*" means the base; absolute URLs stand; anything else resolves per RFC 3986.
func resolveURL(base, ref string) (string, error) {
	if ref == "" || ref == "*" {
		return base, nil
	}
	if strings.Contains(ref, "://") {
		return ref, nil
	}
	bu, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	ru, err := url.Parse(ref)
	if err != nil {
		return "", err
	}
	if ru.IsAbs() {
		return ru.String(), nil
	}
	return bu.ResolveReference(ru).String(), nil
}

// parseSprop extracts sprop-parameter-sets (base64 NALs) from an a=fmtp line body.
func parseSprop(fmtp string) (sps, pps []byte) {
	const key = "sprop-parameter-sets="
	i := strings.Index(fmtp, key)
	if i < 0 {
		return nil, nil
	}
	rest := fmtp[i+len(key):]
	if j := strings.IndexByte(rest, ';'); j >= 0 {
		rest = rest[:j]
	}
	parts := strings.Split(rest, ",")
	for k, p := range parts {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(p))
		if err != nil || len(raw) == 0 {
			continue
		}
		switch k {
		case 0:
			sps = raw
		case 1:
			pps = raw
		}
	}
	return sps, pps
}

// parseSDP picks the first video media with `a=rtpmap:<pt> H264/90000` and
// resolves its control URL and the aggregate URL.
func parseSDP(body []byte, contentBase, contentLoc, described string) (*sdpMedia, error) {
	text := strings.ReplaceAll(string(body), "\r\n", "\n")
	describedTrimmed := strings.Trim(described, "<>")
	base := describedTrimmed
	if v := strings.Trim(contentBase, "<>"); v != "" {
		base = v
	} else if v := strings.Trim(contentLoc, "<>"); v != "" {
		base = v
	}
	var sessControl string
	var res *sdpMedia

	inMedia := false
	var mType string
	var fmts []string
	var mControl string
	var rtpmap map[string]string
	var fmtps map[string]string

	endMedia := func() {
		if inMedia && mType == "video" && res == nil {
			for _, pt := range fmts {
				if rtpmap[pt] == "H264/90000" {
					ctl := mControl
					if ctl == "" {
						ctl = sessControl
					}
					c, err := resolveURL(base, ctl)
					if err != nil {
						return
					}
					// The aggregate for PLAY and later requests: session-level
					// a=control resolved against the base, else the
					// described URL (not necessarily the base).
					agg := describedTrimmed
					if sessControl != "" {
						if a, err := resolveURL(base, sessControl); err == nil {
							agg = a
						}
					}
					npt, err := strconv.Atoi(pt)
					if err != nil {
						return
					}
					m := &sdpMedia{control: c, agg: agg, pt: npt}
					m.spropSPS, m.spropPPS = parseSprop(fmtps[pt])
					res = m
					return
				}
			}
		}
	}
	reset := func() {
		mType = ""
		fmts = nil
		mControl = ""
		rtpmap = map[string]string{}
		fmtps = map[string]string{}
	}

	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimRight(ln, "\r")
		switch {
		case strings.HasPrefix(ln, "m="):
			endMedia()
			if res != nil {
				inMedia = false
				continue
			}
			inMedia = true
			reset()
			f := strings.Fields(ln)
			if len(f) >= 4 {
				mType = strings.TrimPrefix(f[0], "m=")
				fmts = f[3:]
			}
		case strings.HasPrefix(ln, "a=rtpmap:") && inMedia:
			rest := ln[len("a=rtpmap:"):]
			sp := strings.SplitN(rest, " ", 2)
			if len(sp) == 2 {
				rtpmap[strings.TrimSpace(sp[0])] = strings.TrimSpace(sp[1])
			}
		case strings.HasPrefix(ln, "a=fmtp:") && inMedia:
			rest := ln[len("a=fmtp:"):]
			sp := strings.SplitN(rest, " ", 2)
			if len(sp) == 2 {
				fmtps[strings.TrimSpace(sp[0])] = strings.TrimSpace(sp[1])
			}
		case strings.HasPrefix(ln, "a=control:"):
			ctl := strings.TrimSpace(ln[len("a=control:"):])
			if inMedia {
				if mControl == "" {
					mControl = ctl
				}
			} else if sessControl == "" {
				sessControl = ctl
			}
		}
	}
	endMedia()
	if res == nil {
		return nil, errors.New("no video media with a=rtpmap H264/90000")
	}
	return res, nil
}
