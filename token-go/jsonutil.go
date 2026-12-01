package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

var errBadJSON = errors.New("bad json")

// parseJSON parses exactly one JSON value, rejects invalid UTF-8, unpaired
// surrogate escapes, and repeated object member names at any depth.
func parseJSON(data []byte) (any, error) {
	if !utf8.Valid(data) || !validUnicodeEscapes(data) {
		return nil, errBadJSON
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	v, err := parseJSONValue(dec)
	if err != nil {
		return nil, errBadJSON
	}

	if _, err := dec.Token(); err != io.EOF {
		return nil, errBadJSON
	}
	return v, nil
}

func parseJSONValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}

	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			return parseJSONObject(dec)
		case '[':
			return parseJSONArray(dec)
		default:
			return nil, errBadJSON
		}
	case string:
		return t, nil
	case json.Number:
		return t, nil
	case bool:
		return t, nil
	case nil:
		return nil, nil
	default:
		return nil, errBadJSON
	}
}

func parseJSONObject(dec *json.Decoder) (any, error) {
	obj := make(map[string]any)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errBadJSON
		}
		if _, exists := obj[key]; exists {
			return nil, errBadJSON
		}
		value, err := parseJSONValue(dec)
		if err != nil {
			return nil, err
		}
		obj[key] = value
	}
	end, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if end != json.Delim('}') {
		return nil, errBadJSON
	}
	return obj, nil
}

func parseJSONArray(dec *json.Decoder) (any, error) {
	arr := make([]any, 0)
	for dec.More() {
		value, err := parseJSONValue(dec)
		if err != nil {
			return nil, err
		}
		arr = append(arr, value)
	}
	end, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if end != json.Delim(']') {
		return nil, errBadJSON
	}
	return arr, nil
}

// validUnicodeEscapes walks JSON string literals and ensures surrogate
// escape pairs are complete. The JSON decoder already validates the rest of
// the escape syntax.
func validUnicodeEscapes(b []byte) bool {
	inString := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if c != '\\' {
			continue
		}

		i++
		if i >= len(b) {
			return false
		}
		if b[i] != 'u' {
			continue
		}

		if i+4 >= len(b) {
			return false
		}
		u, ok := hex4(b[i+1 : i+5])
		if !ok {
			return false
		}
		i += 4

		switch {
		case u >= 0xD800 && u <= 0xDBFF:
			if i+6 >= len(b) {
				return false
			}
			if b[i+1] != '\\' || b[i+2] != 'u' {
				return false
			}
			lo, ok := hex4(b[i+3 : i+7])
			if !ok || lo < 0xDC00 || lo > 0xDFFF {
				return false
			}
			i += 6
		case u >= 0xDC00 && u <= 0xDFFF:
			return false
		}
	}
	return true
}

func hex4(b []byte) (int, bool) {
	v := 0
	for _, c := range b {
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v += int(c - '0')
		case c >= 'a' && c <= 'f':
			v += int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v += int(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}
