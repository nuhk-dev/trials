package main

import (
	"strconv"
)

// Encoders build the exact JSON shapes sent on the wire. Topic strings
// always match [a-z0-9.-] and the hello id is hex, so they need no
// escaping; data is escaped byte-wise (it is valid UTF-8, having passed
// through encoding/json on the way in).

func encodeHello(e string) []byte {
	b := make([]byte, 0, 12+len(e))
	b = append(b, `{"hello":"`...)
	b = append(b, e...)
	b = append(b, '"', '}')
	return b
}

func encodeSubReply(topic string, last int64) []byte {
	b := make([]byte, 0, 24+len(topic))
	b = append(b, `{"sub":"`...)
	b = append(b, topic...)
	b = append(b, `","last":`...)
	b = strconv.AppendInt(b, last, 10)
	b = append(b, '}')
	return b
}

func encodeUnsubReply(topic string) []byte {
	b := make([]byte, 0, 13+len(topic))
	b = append(b, `{"unsub":"`...)
	b = append(b, topic...)
	b = append(b, '"', '}')
	return b
}

func encodeMessage(topic string, n int64, data string) []byte {
	b := make([]byte, 0, 32+len(topic)+len(data))
	b = append(b, `{"topic":"`...)
	b = append(b, topic...)
	b = append(b, `","n":`...)
	b = strconv.AppendInt(b, n, 10)
	b = append(b, `,"data":"`...)
	b = appendJSONString(b, data)
	b = append(b, '"', '}')
	return b
}

func appendJSONString(b []byte, s string) []byte {
	const hexd = "0123456789abcdef"
	start := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch >= 0x20 && ch != '"' && ch != '\\' {
			continue
		}
		b = append(b, s[start:i]...)
		switch ch {
		case '"':
			b = append(b, '\\', '"')
		case '\\':
			b = append(b, '\\', '\\')
		case '\n':
			b = append(b, '\\', 'n')
		case '\r':
			b = append(b, '\\', 'r')
		case '\t':
			b = append(b, '\\', 't')
		default:
			b = append(b, '\\', 'u', '0', '0', hexd[ch>>4], hexd[ch&0xf])
		}
		start = i + 1
	}
	return append(b, s[start:]...)
}
