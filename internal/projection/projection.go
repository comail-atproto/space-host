package projection

import (
	"database/sql"

	"github.com/comail-atproto/space-host/internal/repository"

	_ "modernc.org/sqlite"
)

type Report struct {
	Version        int               `json:"version"`
	Target         repository.Target `json:"target"`
	Folders        int               `json:"folders"`
	Messages       int               `json:"messages"`
	States         int               `json:"states"`
	Tombstones     int               `json:"tombstones"`
	TotalBytes     int64             `json:"totalBytes"`
	ManifestSHA256 string            `json:"manifestSha256"`
}

func (r Report) Passed() bool {
	return r.Messages == r.States && r.ManifestSHA256 != ""
}

func createSchema(db *sql.DB, target repository.Target) error {
	if _, err := db.Exec(`PRAGMA journal_mode=DELETE;
PRAGMA foreign_keys=ON;
CREATE TABLE projection_meta (provider_origin TEXT NOT NULL, space_uri TEXT NOT NULL, repo_did TEXT NOT NULL, epoch TEXT NOT NULL);
CREATE TABLE folders (rkey TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, role TEXT NOT NULL, uid_validity INTEGER NOT NULL, revision INTEGER NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE messages (
  rkey TEXT PRIMARY KEY, raw BLOB NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
  keywords_json TEXT NOT NULL, delete_pending INTEGER NOT NULL,
  source_message_id TEXT NOT NULL, message_date TEXT NOT NULL, in_reply_to TEXT NOT NULL,
  references_json TEXT NOT NULL
);
CREATE TABLE message_mailboxes (
  rkey TEXT NOT NULL REFERENCES messages(rkey) ON DELETE CASCADE,
  mailbox TEXT NOT NULL REFERENCES folders(name), uid INTEGER NOT NULL,
  uid_validity INTEGER NOT NULL, modseq INTEGER NOT NULL,
  PRIMARY KEY(rkey,mailbox), UNIQUE(mailbox,uid)
);`); err != nil {
		return err
	}
	_, err := db.Exec(`INSERT INTO projection_meta VALUES(?,?,?,?)`, target.ProviderOrigin, target.SpaceURI, target.RepoDID, target.Epoch)
	return err
}
