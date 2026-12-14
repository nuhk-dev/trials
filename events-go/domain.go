package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxBodyBytes = 65536
	maxLabels    = 16
	maxLabelRun  = 40
	maxNoteRun   = 2000
	maxKeyChars  = 100
	defLimit     = 50
	maxLimit     = 500
)

var (
	userRe = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	camRe  = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	uintRe = regexp.MustCompile(`^[0-9]+$`)

	kinds  = map[string]bool{"person": true, "vehicle": true, "animal": true, "motion": true}
	levels = map[string]bool{"view": true, "manage": true}
	roles  = map[string]bool{"admin": true, "member": true, "device": true}
)

func validUser(s string) bool   { return userRe.MatchString(s) }
func validCamID(s string) bool  { return camRe.MatchString(s) }
func validCamStar(s string) bool { return s == "*" || camRe.MatchString(s) }
func validKind(s string) bool   { return kinds[s] }
func validLevel(s string) bool  { return levels[s] }
func validRole(s string) bool   { return roles[s] }

func validLabels(ls []string) bool {
	if ls == nil || len(ls) > maxLabels {
		return false
	}
	seen := make(map[string]bool, len(ls))
	for _, l := range ls {
		n := utf8.RuneCountInString(l)
		if n < 1 || n > maxLabelRun {
			return false
		}
		if seen[l] {
			return false
		}
		seen[l] = true
	}
	return true
}

func validNote(s string) bool { return utf8.RuneCountInString(s) <= maxNoteRun }

// Event is the stored detection event.
type Event struct {
	ID      string   `json:"id"`
	Camera  string   `json:"camera"`
	At      int64    `json:"at"`
	Kind    string   `json:"kind"`
	Labels  []string `json:"labels"`
	Note    string   `json:"note"`
	Version int      `json:"version"`
}

// Grant is one camera-level permission.
type Grant struct {
	Camera string
	Level  string
}

// Access is the caller's role and grants, loaded fresh per request.
type Access struct {
	ID     string
	Role   string
	Grants []Grant
}

// Can reports whether the caller may view or manage the camera.
func (a *Access) Can(camera, level string) bool {
	if a.Role == "admin" {
		return true
	}
	for _, g := range a.Grants {
		if g.Camera != "*" && g.Camera != camera {
			continue
		}
		if level == "view" || g.Level == "manage" {
			return true
		}
	}
	return false
}

// CameraSet returns (all, cams): which cameras the caller may view.
func (a *Access) CameraSet() (bool, []string) {
	if a.Role == "admin" {
		return true, nil
	}
	var cams []string
	for _, g := range a.Grants {
		if g.Camera == "*" {
			return true, nil
		}
		cams = append(cams, g.Camera)
	}
	return false, cams
}

func encodeCursor(at int64, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(at, 10) + ":" + id))
}

func decodeCursor(s string) (int64, string, bool) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return 0, "", false
	}
	atStr, id, ok := strings.Cut(string(b), ":")
	if !ok || id == "" {
		return 0, "", false
	}
	at, err := strconv.ParseInt(atStr, 10, 64)
	if err != nil || at < 0 {
		return 0, "", false
	}
	return at, id, true
}

// canonHash is a deterministic hash of the create body; label order matters.
func canonHash(camera string, at int64, kind string, labels []string) string {
	parts := strings.Join([]string{camera, strconv.FormatInt(at, 10), kind, strings.Join(labels, "\x01")}, "\x00")
	sum := sha256.Sum256([]byte(parts))
	return hex.EncodeToString(sum[:])
}
