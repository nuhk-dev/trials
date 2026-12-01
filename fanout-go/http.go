package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"unicode/utf8"
)

const maxPublishBody = 1 << 20

type app struct {
	hub *Hub
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/publish":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		a.publish(w, r)
	case "/stats":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		a.stats(w)
	case "/ws":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		a.websocket(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (a *app) publish(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxPublishBody+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad request")
		return
	}
	if len(body) > maxPublishBody {
		writeError(w, http.StatusRequestEntityTooLarge, "body too large")
		return
	}

	topic, data, ok := parsePublish(body)
	if !ok {
		writeError(w, http.StatusBadRequest, "malformed json")
		return
	}
	if utf8.RuneCountInString(data) > 16384 {
		writeError(w, http.StatusRequestEntityTooLarge, "data too large")
		return
	}
	if !validTopic(topic) {
		writeError(w, http.StatusBadRequest, "bad topic")
		return
	}

	n := a.hub.publish(topic, data)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(struct {
		N uint64 `json:"n"`
	}{n})
}

func (a *app) stats(w http.ResponseWriter) {
	clients, dropped := a.hub.stats()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(struct {
		Clients int   `json:"clients"`
		Dropped int64 `json:"dropped"`
	}{clients, dropped})
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}

func writeError(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
	}{message})
}

func validTopic(s string) bool {
	if len(s) < 1 || len(s) > 60 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// parsePublish accepts exactly one object with exactly the topic and data
// string fields. Duplicate or unknown fields are malformed.
func parsePublish(body []byte) (string, string, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))

	tok, err := dec.Token()
	if err != nil {
		return "", "", false
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return "", "", false
	}

	var topic, data string
	var haveTopic, haveData bool

	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return "", "", false
		}
		key, ok := tok.(string)
		if !ok {
			return "", "", false
		}

		switch key {
		case "topic":
			if haveTopic {
				return "", "", false
			}
			var value any
			if err := dec.Decode(&value); err != nil {
				return "", "", false
			}
			s, ok := value.(string)
			if !ok {
				return "", "", false
			}
			topic = s
			haveTopic = true
		case "data":
			if haveData {
				return "", "", false
			}
			var value any
			if err := dec.Decode(&value); err != nil {
				return "", "", false
			}
			s, ok := value.(string)
			if !ok {
				return "", "", false
			}
			data = s
			haveData = true
		default:
			return "", "", false
		}
	}

	tok, err = dec.Token()
	if err != nil {
		return "", "", false
	}
	delim, ok = tok.(json.Delim)
	if !ok || delim != '}' {
		return "", "", false
	}
	if !haveTopic || !haveData {
		return "", "", false
	}

	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return "", "", false
	}
	return topic, data, true
}
