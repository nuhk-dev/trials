package main

import "context"

// Sentinel errors mapped to HTTP statuses by the handlers.
var (
	ErrNotFound       = errSentinel("not found")
	ErrUserNotFound   = errSentinel("user not found")
	ErrLastAdmin      = errSentinel("last admin")
	ErrRoleDevice     = errSentinel("device with manage grant")
	ErrGrantDevice    = errSentinel("manage grant for device")
	ErrVersion        = errSentinel("version mismatch")
	ErrIdemConflict   = errSentinel("idempotency key body mismatch")
)

type errSentinel string

func (e errSentinel) Error() string { return string(e) }

// ListFilter is one GET /events query.
type ListFilter struct {
	All      bool // all cameras allowed (admin or '*' grant)
	Cams     []string
	Camera   string
	Kind     string
	From     int64
	HasFrom  bool
	To       int64
	HasTo    bool
	Limit    int
	AfterAt  int64
	AfterID  string
	HasAfter bool
}

// Store is the database behind the service.
type Store interface {
	Migrate(ctx context.Context) error
	SeedAdmin(ctx context.Context, admin string) error
	PurgeExpiredKeys(ctx context.Context) error
	GetAccess(ctx context.Context, id string) (*Access, error)
	PutUser(ctx context.Context, id, role string) error
	DeleteUser(ctx context.Context, id string) error
	PutGrant(ctx context.Context, user, camera, level string) error
	DeleteGrant(ctx context.Context, user, camera string) error
	CreateEvent(ctx context.Context, user string, ev *Event, key, hash string) (*Event, error)
	GetEvent(ctx context.Context, id string) (*Event, error)
	PatchEvent(ctx context.Context, id, note string, version int) (*Event, error)
	DeleteEvent(ctx context.Context, id string) error
	ListEvents(ctx context.Context, f ListFilter) ([]Event, string, error)
}
