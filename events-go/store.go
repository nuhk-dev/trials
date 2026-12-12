package main

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// dbBudget is the time a single request may spend talking to the database.
// It is well under the 2 s the service is allowed to take before answering
// 503, so a dead database never slows an answer past the deadline.
const dbBudget = 1700 * time.Millisecond

const maxBody = 64 << 10

var (
	errDBDown       = errors.New("database unavailable")
	errNoUser       = errors.New("unknown user")
	errNotFound     = errors.New("not found")
	errLastAdmin    = errors.New("cannot remove or change the last admin")
	errDeviceManage = errors.New("a device cannot have manage grants")
	errRoleToDevice = errors.New("a user with manage grants cannot become a device")
	errTooLarge     = errors.New("body too large")
	errBad          = errors.New("bad input")
	errTooHot       = errors.New("retry")
)

type server struct {
	pool  *pgxpool.Pool
	admin string
}

// newPool builds the shared connection pool. At most 10 connections are ever
// held, dials are short so a dead database fails fast, and health checks
// drop dead connections so recovery needs no restart.
func newPool(url string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, err
	}
	cfg.MaxConns = 10
	cfg.MinConns = 0
	cfg.HealthCheckPeriod = time.Second
	cfg.MaxConnIdleTime = 30 * time.Second
	cfg.MaxConnLifetime = 5 * time.Minute
	cfg.ConnConfig.ConnectTimeout = 800 * time.Millisecond
	return pgxpool.NewWithConfig(context.Background(), cfg)
}

const schemaSQL = `
CREATE TABLE IF NOT EXISTS users (
	id text PRIMARY KEY,
	role text NOT NULL CHECK (role IN ('admin','member','device'))
);
CREATE TABLE IF NOT EXISTS grants (
	"user" text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	camera text NOT NULL,
	level text NOT NULL CHECK (level IN ('view','manage')),
	PRIMARY KEY ("user", camera)
);
CREATE TABLE IF NOT EXISTS events (
	id text PRIMARY KEY,
	camera text NOT NULL,
	at bigint NOT NULL CHECK (at >= 0),
	kind text NOT NULL CHECK (kind IN ('person','vehicle','animal','motion')),
	labels text[] NOT NULL DEFAULT '{}',
	note text NOT NULL DEFAULT '',
	version bigint NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS events_at_id_idx ON events (at DESC, id DESC);
CREATE TABLE IF NOT EXISTS idempotency (
	"user" text NOT NULL,
	"key" text NOT NULL,
	event_id text NOT NULL DEFAULT '',
	body_hash text NOT NULL,
	created_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY ("user", "key")
);
CREATE INDEX IF NOT EXISTS idempotency_created_idx ON idempotency (created_at);
`

// maintain migrates, keeps the admin user present and sweeps expired
// idempotency keys. It loops forever and simply waits while the database is
// unreachable.
func (s *server) maintain(ctx context.Context) {
	var lastClean time.Time
	for {
		if s.pool != nil {
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			if err := s.migrate(cctx); err == nil {
				_ = s.ensureAdmin(cctx)
				if time.Since(lastClean) > time.Minute {
					_, _ = s.pool.Exec(cctx, `DELETE FROM idempotency WHERE created_at < now() - interval '24 hours'`)
					lastClean = time.Now()
				}
			}
			cancel()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// migrate creates the schema. Several copies may run it at once; the
// transaction-level advisory lock serialises them so CREATE ... IF NOT EXISTS
// never races another copy.
func (s *server) migrate(ctx context.Context) error {
	if s.pool == nil {
		return errDBDown
	}
	c, err := s.pool.Acquire(ctx)
	if err != nil {
		return errDBDown
	}
	defer c.Release()
	tx, err := c.Begin(ctx)
	if err != nil {
		return errDBDown
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(776655)"); err != nil {
		return errDBDown
	}
	if _, err := tx.Exec(ctx, schemaSQL); err != nil {
		return errDBDown
	}
	if err := tx.Commit(ctx); err != nil {
		return errDBDown
	}
	return nil
}

// ensureAdmin creates the $ADMIN user as admin whenever the database is
// reachable and holds no users. SERIALIZABLE makes "check empty, then insert"
// safe against a concurrent user creation: one of the two transactions is
// aborted and retried and sees the other's user.
func (s *server) ensureAdmin(ctx context.Context) error {
	return s.ssi(ctx, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM users)").Scan(&exists); err != nil {
			return err
		}
		if exists {
			return nil
		}
		_, err := tx.Exec(ctx, "INSERT INTO users(id, role) VALUES($1,'admin') ON CONFLICT (id) DO NOTHING", s.admin)
		return err
	})
}

func (s *server) acquire(ctx context.Context) (*pgxpool.Conn, error) {
	if s.pool == nil {
		return nil, errDBDown
	}
	c, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, errDBDown
	}
	return c, nil
}

func (s *server) inTx(ctx context.Context, iso pgx.TxIsoLevel, fn func(pgx.Tx) error) error {
	c, err := s.acquire(ctx)
	if err != nil {
		return err
	}
	defer c.Release()
	tx, err := c.BeginTx(ctx, pgx.TxOptions{IsoLevel: iso})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func isSerialization(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "40001"
}

// ssi runs fn in a SERIALIZABLE transaction, retrying on SQLSTATE 40001.
// This is what makes the last-admin rules hold "even when several requests
// try at once" across every running copy: Postgres itself refuses schedules
// where two transactions would both pass the last-admin check.
func (s *server) ssi(ctx context.Context, fn func(pgx.Tx) error) error {
	for attempt := 0; attempt < 12; attempt++ {
		err := s.inTx(ctx, pgx.Serializable, fn)
		if err == nil || !isSerialization(err) {
			return mapDBErr(err)
		}
		if ctx.Err() != nil {
			return errDBDown
		}
		select {
		case <-time.After(time.Duration(2+3*attempt) * time.Millisecond):
		case <-ctx.Done():
			return errDBDown
		}
	}
	return errTooHot
}

// mapDBErr keeps the control-flow sentinels and turns everything else into a
// database outage so callers answer 503.
func mapDBErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, errNotFound) || errors.Is(err, errLastAdmin) || errors.Is(err, errDeviceManage) || errors.Is(err, errRoleToDevice) || errors.Is(err, errNoUser) || errors.Is(err, errTooHot) {
		return err
	}
	return errDBDown
}

// readLimited reads the request body, failing when it is over 64 KiB.
func readLimited(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxBody {
		return nil, errTooLarge
	}
	return b, nil
}
