package main

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"strconv"
	"unicode/utf8"
)

type jsonFrame struct {
	isObject  bool
	expectKey bool
	keys      map[string]struct{}
}

// validJSONObject reports whether data is exactly one UTF-8 JSON object with
// no duplicate member names at any depth.
func validJSONObject(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	return validJSONNoDuplicateNames(data)
}

// validJSONNoDuplicateNames validates a single JSON value and rejects repeated
// member names in any object, at any nesting depth.
func validJSONNoDuplicateNames(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	var stack []*jsonFrame
	topLevelValues := 0

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return false
		}

		if len(stack) == 0 {
			topLevelValues++
			if topLevelValues > 1 {
				return false
			}
		}

		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				markValueConsumed(stack)
				stack = append(stack, &jsonFrame{
					isObject:  true,
					expectKey: true,
					keys:      make(map[string]struct{}),
				})
			case '[':
				markValueConsumed(stack)
				stack = append(stack, &jsonFrame{isObject: false})
			case '}', ']':
				if len(stack) == 0 {
					return false
				}
				stack = stack[:len(stack)-1]
			default:
				return false
			}
		case string:
			consumed := false
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				if top.isObject && top.expectKey {
					if _, exists := top.keys[t]; exists {
						return false
					}
					top.keys[t] = struct{}{}
					top.expectKey = false
					consumed = true
				}
			}
			if !consumed {
				markValueConsumed(stack)
			}
		default:
			markValueConsumed(stack)
		}
	}

	return topLevelValues == 1 && len(stack) == 0
}

func markValueConsumed(stack []*jsonFrame) {
	if len(stack) == 0 {
		return
	}
	top := stack[len(stack)-1]
	if top.isObject {
		top.expectKey = true
	}
}

func jsonString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

func jsonNumber(raw json.RawMessage) (float64, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return 0, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return 0, false
	}
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(n.String(), 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return 0, false
	}
	return f, true
}
