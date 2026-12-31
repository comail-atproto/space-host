# Vault storage and rollback

The broker admits 12,000 accounts by default. The optional `accountLimit`
configuration field accepts 1 through 100,000. Lowering it below the durable
admission count fails startup; it does not discard accounts. Capacity responses
and admission metrics use this setting, or the lower signup limit below.
Existing accounts can still sign in when the registry is full.

`COMAIL_SPACES_SIGNUP_LIMIT` sets a lower limit for new people only. Set a
positive decimal integer in the broker environment and restart to apply it. An
unset value means the account limit. So does an invalid value, which the broker
logs. At this count, a new person gets `admission_full` before the consent
screen, and Inbox shows the waitlist. Members still sign in, move their mailbox
and add group mailboxes. A person who started before the limit can still finish
or try again. At most 1,000 people can be at that point, so the count can go past
this limit. The capacity response then reports the count itself as the limit,
because Inbox rejects a count above it. Lowering the signup limit below the count
does not stop the broker.

## Storage

The vault uses the existing SQLite dependency. Each OAuth session, authorization
request, and application record has its own row. Each admission has its own
record, with small separate records for its metadata path claims, provider
certificate, and the admission count. One transaction applies admission and
certificate changes, so a concurrent broker cannot bypass the account limit or
reuse another account's metadata path.

Names and values use AES-256-GCM with fresh random nonces. The additional
authenticated data binds each ciphertext to its keyed lookup hash and format.
The owner-only 32-byte key file is unchanged. Lookup and namespace hashes use
HMAC-SHA-256; DIDs, paths, credentials, and expiration times are not plaintext
index columns. SQLite exposes record categories, row sizes, and equality within
a namespace. No mail content or mail metadata is added to the vault.

An encrypted manifest binds the row count and a digest of the complete encrypted
row set. Open verifies every row, its index fields, and the manifest. Reads
verify the manifest and each requested row. Whole-set deletion or replay is
checked at open; corrupt or swapped row contents fail on read. As with the
legacy vault, replaying a complete old store with its key is not prevented.

Writes use full SQLite synchronization and WAL transactions. The existing vault
file lock serializes writers across processes. Readers use SQLite snapshots and
do not wait for the admission writer's file lock. Stores for the same vault
share one connection pool per process. Files and sidecars must remain
owner-only, in an owner-only directory. Replacing an open database fails closed.
Stop all readers and writers before moving or restoring it.

Application records remain limited to 2 MiB. Other encrypted entries are bounded
at 32 MiB so that a session from the 16 MiB legacy vault remains readable.
The database is limited to 262,144
SQLite pages (1 GiB with its default 4 KiB pages), and three million entries.
These are storage safety bounds, separate from the admitted-account limit.
Creating flow state or setting a record inspects at most sixteen rows for expired
state. It does not scan every account or start an expiry worker per account.

## Threat model

The vault database and key file are both owner-only files of the broker user.
A party that can write the database as that user can also read the key.
Complete-set verification runs at every open. Per-row AEAD binds each ciphertext
to its account, name, and category. Replay of an older ciphertext for the same
row, or hiding a row while the process runs, is not detected until the next open.

## First open and recovery

Before the first upgrade, stop all broker slots and operator commands that use
any of these vaults. Back up each existing vault and its key using the paths in
the broker config. Save the pre-upgrade broker config as well. The vault paths
include the main `vaultFile` and `vaultKeyFile`, plus
the `vaultFile` and `vaultKeyFile` under `calendar`, `contacts`, and `files`
when configured. Some groupware vaults open on the first request, so they can
migrate after the broker starts.

Keep new operator binaries away from older brokers during the upgrade. An
operator command such as `--certificate-transition` can migrate the main vault
on open. The main vault refuses migration while a lock-aware broker holds its
marker. Stop older releases and groupware vault users through the deployment
procedure, since they may not hold that marker.

The first open recognizes the `CMPDSV02` legacy format. Under the existing file
lock, it decrypts the old file, builds a new database in the same directory,
commits it, and checks every encrypted row and the manifest. Only then does it
link the original file to `<vaultFile>.legacy` and atomically replace the primary
path. Directory changes are synchronized before and after replacement. The old
key and backup remain in place.

A crash before publication leaves the old primary usable. A crash after the
backup link is created can retry with that same backup. A crash after publication
leaves a verified SQLite store and the old backup. Incomplete
`.oauth-vault-sqlite-*` files are encrypted scratch files, never active stores;
an operator can remove them after all vault users stop. A conflicting legacy
backup or SQLite sidecars beside a restored legacy primary cause startup to fail.
The broker checks the legacy file before SQLite can replay any journal.
Do not delete evidence of a failed migration to force startup.

The admission record is then split in one SQLite transaction. The old record
becomes a small versioned count record only when all admission rows and uniqueness
claims validate. An interrupted transaction leaves the original admission record
readable. Configured seeds are applied atomically.

## Backups and rollback

Copying only a live SQLite main file is not a safe backup: recent commits may be
in `<vaultFile>-wal`. Use a consistent SQLite backup, or stop every process that
uses this vault and preserve the database and any sidecars together. Keep the
key separately with the same owner-only permissions. Verify a restored copy by
opening it and checking the durable account count and representative sessions.
Do not restore over a running broker.

**A code revert alone cannot roll back this format.** Every release before this
storage change rejects the SQLite primary as an invalid vault, at any account
count. This is a stricter rollback boundary than the old account-count limit.

To restore the pre-migration state, stop all vault users through the deployment
procedure. Restore the pre-upgrade broker config or a config supported by the
older release. Remove `accountLimit` when the older broker does not support it.
For each migrated vault, preserve the SQLite database, sidecars, key, and legacy
backup for recovery. Restore the pre-upgrade vault and its matching key to the
restored config's paths. Use `<vaultFile>.legacy` and its matching key if
restoring the snapshot taken at migration. Move SQLite sidecars out of the active
paths. For a vault first created by the new release, preserve it and its key
outside the active paths to restore the prior state, when the vault was absent.
Leave any vault still in the legacy format in place.

Disable any SQLite-capable `ExecStartPre` certificate transition helper, then
start the older release through CI/CD. Verify the main admission count and
check a representative login or session for each enabled service. Move the
retained legacy backups outside their active backup names before a later
upgrade. A different existing `<vaultFile>.legacy` causes migration to fail.

The legacy backup is a snapshot taken at migration. It contains no later
admissions, client keys, ready records, or token refreshes. Restoring it can lose
access to newly admitted accounts and leave old refresh tokens unusable. Those
users must sign in again. There is no export of current SQLite state to the old
format in this change. Prefer a forward fix when post-migration state must be
preserved.

The earlier rollback restriction still applies to a restored legacy snapshot:
do not roll back below v0.19.0 with more than 512 accounts or an 8 MiB vault.
Check the destination release's exact bounds before restoring it. Reducing
`accountLimit` does not make a larger legacy snapshot readable by an older release.
