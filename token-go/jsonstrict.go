package main

import (
	"bytes"
	"encoding/json"
	"errors"
)

// parseJSONStrict parses exactly one JSON value, rejecting any repeated
// object name at any depth. Numbers are kept as json.Number.
func parseJSONStrict(src []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(src))
	dec.UseNumber()
	v, err := strictValue(dec)
	if err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

func strictValue(dec *json.Decoder) (any, error) {
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch tok := t.(type) {
	case json.Delim:
		switch tok {
		case '{':
			m := map[string]any{}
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
					return nil, errors.New("duplicate object name")
				}
				val, err := strictValue(dec)
				if err != nil {
					return nil, err
				}
				m[key] = val
			}
			ct, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if d, ok := ct.(json.Delim); !ok || d != '}' {
				return nil, errors.New("unterminated object")
			}
			return m, nil
		case '[':
			arr := []any{}
			for dec.More() {
				val, err := strictValue(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			ct, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if d, ok := ct.(json.Delim); !ok || d != ']' {
				return nil, errors.New("unterminated array")
			}
			return arr, nil
		default:
			return nil, errors.New("unexpected delimiter")
		}
	case string, json.Number, bool:
		return tok, nil
	case nil:
		return nil, nil
	}
	return nil, errors.New("unexpected token")
}
