package main

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type pgStore struct {
	pool *pgxpool.Pool
}

func newPGStore(url string) (*pgStore, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, err
	}
	cfg.MaxConns = 10
	cfg.MinConns = 0
	cfg.MinIdleConns = 1
	cfg.MaxConnIdleTime = time.Second
	cfg.MaxConnLifetime = 5 * time.Minute
	cfg.HealthCheckPeriod = time.Second
	// Bound the TCP dial. pgx has no dial timeout by default, and during a
	// database restart the port may accept (kernel backlog) without ever
	// answering; an unbounded dial would stall a request for its whole
	// deadline. (The struct field ConnectTimeout is only read by
	// ParseConfig, so set the DialFunc directly.)
	dialer := &net.Dialer{Timeout: 600 * time.Millisecond, KeepAlive: time.Second}
	cfg.ConnConfig.DialFunc = dialer.DialContext
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		return nil, err
	}
	return &pgStore{pool: pool}, nil
}

var schema = []string{
	`CREATE TABLE IF NOT EXISTS users (
		id text PRIMARY KEY,
		role text NOT NULL CHECK (role IN ('admin','member','device'))
	)`,
	`CREATE TABLE IF NOT EXISTS grants (
		user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		camera text NOT NULL,
		level text NOT NULL CHECK (level IN ('view','manage')),
		PRIMARY KEY (user_id, camera)
	)`,
	`CREATE TABLE IF NOT EXISTS events (
		id text PRIMARY KEY,
		camera text NOT NULL,
		at bigint NOT NULL,
		kind text NOT NULL CHECK (kind IN ('person','vehicle','animal','motion')),
		labels jsonb NOT NULL DEFAULT '[]'::jsonb,
		note text NOT NULL DEFAULT '',
		version integer NOT NULL DEFAULT 1
	)`,
	`CREATE INDEX IF NOT EXISTS events_at_id_idx ON events (at DESC, id DESC)`,
	`CREATE TABLE IF NOT EXISTS idempotency (
		user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		key text NOT NULL,
		body_hash text NOT NULL,
		event_id text NOT NULL,
		created_at timestamptz NOT NULL DEFAULT now(),
		PRIMARY KEY (user_id, key)
	)`,
}

func (s *pgStore) Migrate(ctx context.Context) error {
	for _, stmt := range schema {
		if _, err := s.pool.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func (s *pgStore) SeedAdmin(ctx context.Context, admin string) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO users (id, role)
		 SELECT $1, 'admin'
		 WHERE NOT EXISTS (SELECT 1 FROM users)
		 ON CONFLICT (id) DO NOTHING`, admin)
	return err
}

func (s *pgStore) PurgeExpiredKeys(ctx context.Context) error {
	_, err := s.pool.Exec(ctx,
		`DELETE FROM idempotency WHERE created_at < now() - interval '24 hours'`)
	return err
}

func (s *pgStore) GetAccess(ctx context.Context, id string) (*Access, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT u.role, g.camera, g.level
		 FROM users u LEFT JOIN grants g ON g.user_id = u.id
		 WHERE u.id = $1
		 ORDER BY g.camera`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	acc := &Access{ID: id}
	for rows.Next() {
		var cam, lvl *string
		if err := rows.Scan(&acc.Role, &cam, &lvl); err != nil {
			return nil, err
		}
		if cam != nil && lvl != nil {
			acc.Grants = append(acc.Grants, Grant{Camera: *cam, Level: *lvl})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if acc.Role == "" {
		return nil, nil // no such user
	}
	return acc, nil
}

func (s *pgStore) PutUser(ctx context.Context, id, role string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	admins, err := lockAdmins(ctx, tx)
	if err != nil {
		return err
	}
	var curRole string
	exists := tx.QueryRow(ctx, `SELECT role FROM users WHERE id = $1 FOR UPDATE`, id).Scan(&curRole) == nil
	if exists && curRole == "admin" && role != "admin" && admins <= 1 {
		return ErrLastAdmin
	}
	if role == "device" && exists {
		var n int
		if err := tx.QueryRow(ctx,
			`SELECT count(*) FROM grants WHERE user_id = $1 AND level = 'manage'`, id).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrRoleDevice
		}
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO users (id, role) VALUES ($1, $2)
		 ON CONFLICT (id) DO UPDATE SET role = EXCLUDED.role`, id, role); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func lockAdmins(ctx context.Context, tx pgx.Tx) (int, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM users WHERE role = 'admin' FOR UPDATE`)
	if err != nil {
		return 0, err
	}
	n := 0
	for rows.Next() {
		n++
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	rows.Close()
	return n, nil
}

func (s *pgStore) DeleteUser(ctx context.Context, id string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	admins, err := lockAdmins(ctx, tx)
	if err != nil {
		return err
	}
	var role string
	if tx.QueryRow(ctx, `SELECT role FROM users WHERE id = $1 FOR UPDATE`, id).Scan(&role) == nil {
		if role == "admin" && admins <= 1 {
			return ErrLastAdmin
		}
	}
	tag, err := tx.Exec(ctx, `DELETE FROM users WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return tx.Commit(ctx)
}

func (s *pgStore) PutGrant(ctx context.Context, user, camera, level string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var role string
	if tx.QueryRow(ctx, `SELECT role FROM users WHERE id = $1 FOR UPDATE`, user).Scan(&role) != nil {
		return ErrUserNotFound
	}
	if role == "device" && level == "manage" {
		return ErrGrantDevice
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO grants (user_id, camera, level) VALUES ($1, $2, $3)
		 ON CONFLICT (user_id, camera) DO UPDATE SET level = EXCLUDED.level`,
		user, camera, level); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *pgStore) DeleteGrant(ctx context.Context, user, camera string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM grants WHERE user_id = $1 AND camera = $2`, user, camera)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

const eventCols = `id, camera, at, kind, labels, note, version`

func scanEvent(row pgx.Row) (Event, error) {
	var ev Event
	err := row.Scan(&ev.ID, &ev.Camera, &ev.At, &ev.Kind, &ev.Labels, &ev.Note, &ev.Version)
	if ev.Labels == nil {
		ev.Labels = []string{}
	}
	return ev, err
}

func insertEvent(ctx context.Context, ex execer, ev Event) error {
	_, err := ex.Exec(ctx,
		`INSERT INTO events (id, camera, at, kind, labels, note, version)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		ev.ID, ev.Camera, ev.At, ev.Kind, ev.Labels, ev.Note, ev.Version)
	return err
}

func (s *pgStore) CreateEvent(ctx context.Context, user string, ev *Event, key, hash string) (*Event, error) {
	if key == "" {
		if err := insertEvent(ctx, s.pool, *ev); err != nil {
			return nil, err
		}
		return ev, nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx,
		`DELETE FROM idempotency WHERE user_id = $1 AND key = $2 AND created_at < now() - interval '24 hours'`,
		user, key); err != nil {
		return nil, err
	}
	tag, err := tx.Exec(ctx,
		`INSERT INTO idempotency (user_id, key, body_hash, event_id)
		 VALUES ($1, $2, $3, $4) ON CONFLICT (user_id, key) DO NOTHING`,
		user, key, hash, ev.ID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 1 {
		if err := insertEvent(ctx, tx, *ev); err != nil {
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return ev, nil
	}
	var oldHash, eid string
	if err := tx.QueryRow(ctx,
		`SELECT body_hash, event_id FROM idempotency WHERE user_id = $1 AND key = $2`,
		user, key).Scan(&oldHash, &eid); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// expired row was just deleted; treat as fresh by inserting now
			if _, err := tx.Exec(ctx,
				`INSERT INTO idempotency (user_id, key, body_hash, event_id) VALUES ($1, $2, $3, $4)`,
				user, key, hash, ev.ID); err != nil {
				return nil, err
			}
			if err := insertEvent(ctx, tx, *ev); err != nil {
				return nil, err
			}
			if err := tx.Commit(ctx); err != nil {
				return nil, err
			}
			return ev, nil
		}
		return nil, err
	}
	if oldHash != hash {
		return nil, ErrIdemConflict
	}
	out, err := scanEvent(tx.QueryRow(ctx,
		`SELECT `+eventCols+` FROM events WHERE id = $1`, eid))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *pgStore) GetEvent(ctx context.Context, id string) (*Event, error) {
	ev, err := scanEvent(s.pool.QueryRow(ctx,
		`SELECT `+eventCols+` FROM events WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &ev, nil
}

func (s *pgStore) PatchEvent(ctx context.Context, id, note string, version int) (*Event, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	ev, err := scanEvent(tx.QueryRow(ctx,
		`SELECT `+eventCols+` FROM events WHERE id = $1 FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if ev.Version != version {
		return nil, ErrVersion
	}
	out, err := scanEvent(tx.QueryRow(ctx,
		`UPDATE events SET note = $2, version = version + 1 WHERE id = $1 RETURNING `+eventCols,
		id, note))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *pgStore) DeleteEvent(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM events WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

const listSQL = `SELECT ` + eventCols + ` FROM events
	WHERE ($1::boolean OR camera = ANY($2::text[]))
	  AND ($3::text = '' OR camera = $3::text)
	  AND ($4::text = '' OR kind = $4::text)
	  AND (NOT $5::boolean OR at >= $6::bigint)
	  AND (NOT $7::boolean OR at < $8::bigint)
	  AND (NOT $9::boolean OR (at, id) < ($10::bigint, $11::text))
	ORDER BY at DESC, id DESC
	LIMIT $12::bigint`

func (s *pgStore) ListEvents(ctx context.Context, f ListFilter) ([]Event, string, error) {
	args := []any{
		f.All, f.Cams,
		f.Camera, f.Kind,
		f.HasFrom, f.From,
		f.HasTo, f.To,
		f.HasAfter, f.AfterAt, f.AfterID,
		int64(f.Limit) + 1,
	}
	rows, err := s.pool.Query(ctx, listSQL, args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		ev, err := scanEvent(rows)
		if err != nil {
			return nil, "", err
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > f.Limit {
		last := out[f.Limit-1]
		next = encodeCursor(last.At, last.ID)
		out = out[:f.Limit]
	}
	return out, next, nil
}
