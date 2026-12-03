package main

import (
	"encoding/base64"
	"errors"
	"sort"
	"strconv"
	"strings"
)

type sdpInfo struct {
	sessionControl    string
	hasSessionControl bool
	mediaControl      string
	pt                uint8
	sprop             [][]byte
}

type sdpMedia struct {
	kind    string
	formats []string
	rtpmap  map[int]string
	fmtp    map[int]string
	control string
}

func isH264(enc string) bool {
	enc = strings.TrimSpace(enc)
	l := strings.ToLower(enc)
	return l == "h264/90000" || strings.HasPrefix(l, "h264/90000/")
}

// parseSDP finds the first video media with an H264/90000 rtpmap.
func parseSDP(body string) (*sdpInfo, error) {
	info := &sdpInfo{}
	var medias []*sdpMedia
	var cur *sdpMedia
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if len(line) < 2 || line[1] != '=' {
			continue
		}
		k, v := line[0], line[2:]
		switch k {
		case 'm':
			f := strings.Fields(v)
			cur = &sdpMedia{rtpmap: map[int]string{}, fmtp: map[int]string{}}
			if len(f) > 0 {
				cur.kind = f[0]
			}
			if len(f) > 3 {
				cur.formats = f[3:]
			}
			medias = append(medias, cur)
		case 'a':
			name, val, _ := strings.Cut(v, ":")
			val = strings.TrimSpace(val)
			switch strings.ToLower(name) {
			case "control":
				if cur == nil {
					info.sessionControl = val
					info.hasSessionControl = true
				} else {
					cur.control = val
				}
			case "rtpmap", "fmtp":
				if cur == nil {
					continue
				}
				ptStr, rest, _ := strings.Cut(val, " ")
				pt, err := strconv.Atoi(strings.TrimSpace(ptStr))
				if err != nil || pt < 0 || pt > 127 {
					continue
				}
				if strings.EqualFold(name, "rtpmap") {
					cur.rtpmap[pt] = strings.TrimSpace(rest)
				} else {
					cur.fmtp[pt] = strings.TrimSpace(rest)
				}
			}
		}
	}
	for _, m := range medias {
		if m.kind != "video" {
			continue
		}
		pt := -1
		for _, f := range m.formats {
			n, err := strconv.Atoi(f)
			if err != nil {
				continue
			}
			if enc, ok := m.rtpmap[n]; ok && isH264(enc) {
				pt = n
				break
			}
		}
		if pt < 0 {
			keys := make([]int, 0, len(m.rtpmap))
			for k := range m.rtpmap {
				keys = append(keys, k)
			}
			sort.Ints(keys)
			for _, k := range keys {
				if isH264(m.rtpmap[k]) {
					pt = k
					break
				}
			}
		}
		if pt < 0 {
			continue
		}
		info.pt = uint8(pt)
		info.mediaControl = m.control
		info.sprop = parseSprop(m.fmtp[pt])
		return info, nil
	}
	return nil, errors.New("no H264/90000 video media in SDP")
}

func parseSprop(fmtp string) [][]byte {
	var out [][]byte
	for _, p := range strings.Split(fmtp, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "sprop-parameter-sets") {
			continue
		}
		for _, s := range strings.Split(v, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			b, err := base64.StdEncoding.DecodeString(s)
			if err != nil {
				b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
			}
			if err == nil && len(b) > 0 {
				out = append(out, b)
			}
		}
	}
	return out
}
