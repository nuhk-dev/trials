package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net/textproto"
	"strconv"
	"strings"
)

var errUnreadable = errors.New("unreadable data on rtsp connection")

// rtspMsg is a parsed request or response.
type rtspMsg struct {
	isResponse bool
	code       int
	method     string
	path       string
	headers    textproto.MIMEHeader
	body       []byte
}

func (m *rtspMsg) header(k string) string {
	vs := m.headers[textproto.CanonicalMIMEHeaderKey(k)]
	if len(vs) == 0 {
		return ""
	}
	return vs[0]
}

func (m *rtspMsg) allHeaders(k string) []string {
	return m.headers[textproto.CanonicalMIMEHeaderKey(k)]
}

// interFrame is one interleaved RTP/RTCP frame ($ chan len payload).
type interFrame struct {
	ch   byte
	data []byte
}

// encodeInterleaved builds a $-framed packet.
func encodeInterleaved(ch byte, payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	out[0] = '$'
	out[1] = ch
	binary.BigEndian.PutUint16(out[2:4], uint16(len(payload)))
	copy(out[4:], payload)
	return out
}

func readLine(br *bufio.Reader) (string, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// maxBody caps a declared Content-Length we are willing to read.
const maxBody = 4 << 20

// readMsg reads one RTSP message or one interleaved frame.
func readMsg(br *bufio.Reader) (*rtspMsg, *interFrame, error) {
	c, err := br.Peek(1)
	if err != nil {
		return nil, nil, err
	}
	if c[0] == '$' {
		var h [4]byte
		if _, err := io.ReadFull(br, h[:]); err != nil {
			return nil, nil, err
		}
		n := int(binary.BigEndian.Uint16(h[2:4]))
		if n == 0 {
			return nil, nil, errUnreadable
		}
		data := make([]byte, n)
		if _, err := io.ReadFull(br, data); err != nil {
			return nil, nil, err
		}
		return nil, &interFrame{ch: h[1], data: data}, nil
	}
	line, err := readLine(br)
	if err != nil {
		return nil, nil, err
	}
	if line == "" {
		return nil, nil, errUnreadable
	}
	hdrs, err := textproto.NewReader(br).ReadMIMEHeader()
	if err != nil {
		return nil, nil, err
	}
	m := &rtspMsg{headers: hdrs}
	parts := strings.SplitN(line, " ", 3)
	switch {
	case strings.HasPrefix(line, "RTSP/"):
		if len(parts) < 2 {
			return nil, nil, errUnreadable
		}
		m.isResponse = true
		code, err := strconv.Atoi(parts[1])
		if err != nil {
			return nil, nil, errUnreadable
		}
		m.code = code
	case len(parts) >= 3 && strings.HasPrefix(parts[2], "RTSP/"):
		m.method, m.path = parts[0], parts[1]
	default:
		return nil, nil, errUnreadable
	}
	if cl := m.header("Content-Length"); cl != "" {
		n, err := strconv.Atoi(cl)
		if err != nil || n < 0 || n > maxBody {
			return nil, nil, errUnreadable
		}
		if n > 0 {
			m.body = make([]byte, n)
			if _, err := io.ReadFull(br, m.body); err != nil {
				return nil, nil, err
			}
		}
	}
	return m, nil, nil
}
