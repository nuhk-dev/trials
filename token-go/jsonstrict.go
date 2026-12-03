package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

var errJSON = errors.New("bad json")

const maxJSONDepth = 64

// parseStrict parses one JSON value from data. It refuses invalid UTF-8,
// trailing data, excessive nesting and any object that repeats a name
// (at any depth). Numbers are returned as json.Number.
func parseStrict(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, errJSON
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := parseValue(dec, 0)
	if err != nil {
		return nil, errJSON
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errJSON
	}
	return v, nil
}

func parseValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, errJSON
	}
	t, err := dec.Token()
	if err != nil {
		return nil, errJSON
	}
	switch x := t.(type) {
	case json.Delim:
		switch x {
		case '{':
			m := make(map[string]any)
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, errJSON
				}
				k, ok := kt.(string)
				if !ok {
					return nil, errJSON
				}
				if _, dup := m[k]; dup {
					return nil, errJSON
				}
				v, err := parseValue(dec, depth+1)
				if err != nil {
					return nil, errJSON
				}
				m[k] = v
			}
			end, err := dec.Token()
			if err != nil {
				return nil, errJSON
			}
			if d, ok := end.(json.Delim); !ok || d != '}' {
				return nil, errJSON
			}
			return m, nil
		case '[':
			arr := make([]any, 0)
			for dec.More() {
				v, err := parseValue(dec, depth+1)
				if err != nil {
					return nil, errJSON
				}
				arr = append(arr, v)
			}
			end, err := dec.Token()
			if err != nil {
				return nil, errJSON
			}
			if d, ok := end.(json.Delim); !ok || d != ']' {
				return nil, errJSON
			}
			return arr, nil
		default:
			return nil, errJSON
		}
	case string, json.Number, bool, nil:
		return x, nil
	default:
		return nil, errJSON
	}
}
