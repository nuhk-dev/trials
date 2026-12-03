package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
)

var errUnreadable = errors.New("unreadable data from camera")

const (
	maxBody    = 1 << 20
	maxHeaders = 256
)

type header struct{ name, value string }

// message is an RTSP request or response.
type message struct {
	response bool
	status   int
	reason   string
	method   string
	uri      string
	headers  []header
	body     []byte
}

func (m *message) get(name string) string {
	for _, h := range m.headers {
		if strings.EqualFold(h.name, name) {
			return h.value
		}
	}
	return ""
}

func (m *message) getAll(name string) []string {
	var out []string
	for _, h := range m.headers {
		if strings.EqualFold(h.name, name) {
			out = append(out, h.value)
		}
	}
	return out
}

// item is one thing read from the camera connection: an RTSP message,
// an interleaved packet, or the error that ended reading.
type item struct {
	msg     *message
	channel int
	data    []byte
	err     error
}

func readLoop(conn net.Conn, out chan<- item, done <-chan struct{}) {
	r := bufio.NewReaderSize(conn, 65536)
	for {
		it := readItem(r)
		select {
		case out <- it:
		case <-done:
			return
		}
		if it.err != nil {
			return
		}
	}
}

func readItem(r *bufio.Reader) item {
	for {
		b, err := r.ReadByte()
		if err != nil {
			return item{err: err}
		}
		switch b {
		case '\r', '\n':
			continue
		case '$':
			var hdr [3]byte
			if _, err := io.ReadFull(r, hdr[:]); err != nil {
				return item{err: err}
			}
			n := int(binary.BigEndian.Uint16(hdr[1:]))
			buf := make([]byte, n)
			if _, err := io.ReadFull(r, buf); err != nil {
				return item{err: err}
			}
			return item{channel: int(hdr[0]), data: buf}
		default:
			if err := r.UnreadByte(); err != nil {
				return item{err: err}
			}
			m, err := readMessage(r)
			if err != nil {
				return item{err: err}
			}
			return item{msg: m, channel: -1}
		}
	}
}

func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadSlice('\n')
	if err == bufio.ErrBufferFull {
		return "", errUnreadable
	}
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}

func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func readMessage(r *bufio.Reader) (*message, error) {
	line, err := readLine(r)
	if err != nil {
		return nil, err
	}
	m := &message{}
	if strings.HasPrefix(line, "RTSP/") {
		parts := strings.SplitN(line, " ", 3)
		if len(parts) < 2 {
			return nil, errUnreadable
		}
		st, err := strconv.Atoi(parts[1])
		if err != nil || st < 100 || st > 999 {
			return nil, errUnreadable
		}
		m.response = true
		m.status = st
		if len(parts) == 3 {
			m.reason = parts[2]
		}
	} else {
		parts := strings.Split(line, " ")
		if len(parts) != 3 || !isToken(parts[0]) || parts[1] == "" || !strings.HasPrefix(parts[2], "RTSP/") {
			return nil, errUnreadable
		}
		m.method = parts[0]
		m.uri = parts[1]
	}
	for i := 0; ; i++ {
		if i > maxHeaders {
			return nil, errUnreadable
		}
		line, err := readLine(r)
		if err != nil {
			return nil, err
		}
		if line == "" {
			break
		}
		if line[0] == ' ' || line[0] == '\t' {
			if len(m.headers) == 0 {
				return nil, errUnreadable
			}
			last := &m.headers[len(m.headers)-1]
			last.value = strings.TrimSpace(last.value + " " + strings.TrimSpace(line))
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			return nil, errUnreadable
		}
		m.headers = append(m.headers, header{
			name:  strings.TrimSpace(line[:idx]),
			value: strings.TrimSpace(line[idx+1:]),
		})
	}
	if cl := m.get("Content-Length"); cl != "" {
		n, err := strconv.Atoi(cl)
		if err != nil || n < 0 || n > maxBody {
			return nil, errUnreadable
		}
		if n > 0 {
			m.body = make([]byte, n)
			if _, err := io.ReadFull(r, m.body); err != nil {
				return nil, err
			}
		}
	}
	return m, nil
}
