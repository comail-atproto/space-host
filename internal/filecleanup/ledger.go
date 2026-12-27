// Package filecleanup remembers when private file bytes stopped being needed.
package filecleanup

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/comail-atproto/space-host/internal/fileauthority"
	_ "modernc.org/sqlite"
)

// forgetAfter drops the rows of a Space that nobody opened for this long. Its
// clocks restart when somebody opens it again.
const forgetAfter = 180 * 24 * time.Hour

// Ledger is a small local database. It holds only hashes and times. Losing it
// restarts every clock, so bytes can look old too late but never too early.
type Ledger struct{ db *sql.DB }

var _ fileauthority.CleanupLedger = (*Ledger)(nil)

// Open creates the owner-only database when it does not exist.
func Open(ctx context.Context, path string) (*Ledger, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("filecleanup: ledger path must be absolute")
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("filecleanup: ledger must be an owner-only regular file")
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: url.Values{"mode": {"rw"}, "_txlock": {"immediate"}, "_pragma": {"busy_timeout(5000)"}}.Encode()}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS unused_bytes (
 space BLOB NOT NULL, ref BLOB NOT NULL, users BLOB NOT NULL, since INTEGER NOT NULL, seen INTEGER NOT NULL,
 PRIMARY KEY (space, ref)) WITHOUT ROWID`); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Ledger{db: db}, nil
}

func (l *Ledger) Close() error { return l.db.Close() }

type row struct {
	users       string
	since, seen int64
}

// Observe implements fileauthority.CleanupLedger.
func (l *Ledger) Observe(ctx context.Context, target fileauthority.Target, unused map[string][]string, now time.Time) (map[string]time.Time, error) {
	space, at := hash(target.Origin, target.SpaceURI), now.Unix()
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM unused_bytes WHERE seen<?`, now.Add(-forgetAfter).Unix()); err != nil {
		return nil, err
	}
	saved, err := readRows(ctx, tx, space)
	if err != nil {
		return nil, err
	}
	since := make(map[string]time.Time, len(unused))
	for ref, revisions := range unused {
		key, users := hash(ref), hash(revisions...)
		old, found := saved[string(key)]
		delete(saved, string(key))
		first := at
		// A time after now means the machine's clock moved back.
		if found && old.users == string(users) && old.since <= at {
			first = old.since
		}
		since[ref] = time.Unix(first, 0)
		if found && first == old.since && old.users == string(users) && at-old.seen < int64((24*time.Hour).Seconds()) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO unused_bytes(space,ref,users,since,seen) VALUES(?,?,?,?,?)
 ON CONFLICT(space,ref) DO UPDATE SET users=excluded.users, since=excluded.since, seen=excluded.seen`, space, key, users, first, at); err != nil {
			return nil, err
		}
	}
	// A current version needs the remaining references again, or they are gone.
	for key := range saved {
		if _, err := tx.ExecContext(ctx, `DELETE FROM unused_bytes WHERE space=? AND ref=?`, space, []byte(key)); err != nil {
			return nil, err
		}
	}
	return since, tx.Commit()
}

func readRows(ctx context.Context, tx *sql.Tx, space []byte) (map[string]row, error) {
	rows, err := tx.QueryContext(ctx, `SELECT ref,users,since,seen FROM unused_bytes WHERE space=?`, space)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	saved := map[string]row{}
	for rows.Next() {
		var ref, users []byte
		var value row
		if err := rows.Scan(&ref, &users, &value.since, &value.seen); err != nil {
			return nil, err
		}
		value.users = string(users)
		saved[string(ref)] = value
	}
	return saved, rows.Err()
}

func hash(values ...string) []byte {
	sum := sha256.Sum256([]byte(strings.Join(values, "\x00")))
	return sum[:]
}
