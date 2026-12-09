package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// parseStrict decodes JSON rejecting: invalid UTF-8, duplicate object member
// names at any depth, and trailing content after the top-level value. Numbers
// are kept verbatim as json.Number.
func parseStrict(data []byte) (interface{}, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("invalid utf-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := strictValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after JSON value")
	}
	return v, nil
}

func strictValue(dec *json.Decoder) (interface{}, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			m := make(map[string]interface{})
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := kt.(string)
				if !ok {
					return nil, errors.New("bad object key")
				}
				if _, dup := m[key]; dup {
					return nil, fmt.Errorf("duplicate member %q", key)
				}
				v, err := strictValue(dec)
				if err != nil {
					return nil, err
				}
				m[key] = v
			}
			closer, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if d, ok := closer.(json.Delim); !ok || d != '}' {
				return nil, errors.New("bad object end")
			}
			return m, nil
		case '[':
			arr := []interface{}{}
			for dec.More() {
				v, err := strictValue(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
			closer, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if d, ok := closer.(json.Delim); !ok || d != ']' {
				return nil, errors.New("bad array end")
			}
			return arr, nil
		}
		return nil, errors.New("unexpected delimiter")
	case string, json.Number, bool, nil:
		return t, nil
	}
	return nil, errors.New("unexpected token")
}
