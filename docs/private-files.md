# Actor-private file contract

`private-file-authority-v1` defines canonical personal-file metadata and byte
recovery. The broker mounts it only with explicit `files` configuration. It
works on every PDS with Spaces.
Deployment configuration and hosted receipts belong to the infrastructure repository.

## Target and grant

One profile binds one HTTPS provider origin, one actor DID, and one exact
actor-owned `email.atmos.filePersonal` Space key for a new profile. The Space authority
and repository writer are the actor. Request input cannot choose another
origin, actor, Space, repository, collection, or byte endpoint. The provider
transport requires HTTPS; loopback HTTP is available only with its explicit
`AllowHTTP` fixture option.

The grant contains `atproto` and one exact Space grant with `read` and `create`
for these append-only collections:

- `email.atmos.filePersonal.file`
- `email.atmos.filePersonal.tombstone`
- `email.atmos.filePersonal.chunk`
- `email.atmos.filePersonal.manifest`

It has no management, update, delete, mail, calendar, contact, or blob scope.
Only an Inbox sign-in can also hold the optional upload permission described in
"Write files as one blob".

The prototype file profile held only disposable test data and is no longer
accepted. All constructors, grants and clients use the permanent namespace.
File data is off by default.

## Private record-chunk transport

`officialspaces.FilePersonalClient` implements the `PrivateByteStore` contract
with the dedicated `spaces-alpha-20261015-file-personal-record-chunks-v1`
epoch. It writes bounded base64 chunks under content-derived `chunk-<sha256>`
keys, then an immutable `manifest-<sha256>` record. A retry either creates the
same record or checks its normalized JSON value before continuing. Canonical
metadata and bytes still require authenticated source readback before acknowledgment.
Interrupted writes can leave unreferenced chunks, but no file metadata refers
to them until the manifest and canonical metadata read back successfully.
Chunks are at most 192 KiB. This adapter limits each file to 35 MiB (187
chunks) and reserves source capacity for its metadata; it rejects a write
before creating records when the complete authenticated record source would
exceed its 48 MiB representable profile budget.

New files use chunks unless blob writes are on. The adapter uses the
existing authenticated create-only record operation, then reads complete records
through the existing stable latest/CAR/latest source path. It authenticates the complete source and validates file metadata for recovery.
Only the selected download decodes and hashes its manifest and chunks; an
unrelated corrupt byte payload cannot block a healthy file. A damaged signature,
CID, incomplete CAR or invalid metadata still rejects the source.
The schema files define this file-only record profile.

`oauthclient.NewFilePersonal` requests the exact four-collection grant.
`spacecredential.NewFilePersonal` exchanges a delegated OAuth reader into a
fresh HTTP-signature credential that can read only those collections and the
exact actor Space. The broker connects the session and exchanger through its
existing owner credential source.
The optional broker runtime resolves the browser-promoted session from its own
encrypted vault before acquiring either credential. No mailbox or calendar
session can substitute for it.

### Read files stored as one blob

A manifest can name one permissioned blob in the optional `raw` field instead of
chunks. `chunks` is then empty. The blob CID, size and SHA-256 must match the
manifest, and an empty file cannot use a blob. The reader calls
`com.atproto.space.getBlob` with the file Space credential, then checks the size
and SHA-256 before it returns bytes. The file record, file IDs and HTTP API do
not change.

### Write files as one blob

Every new file is saved as one blob when the member's Inbox sign-in includes
`blob:application/octet-stream`. Inbox asks for it with `"fileUploads": true` in
a version 2 login start, on the same permission screen as everything else. If
the PDS or the member refuses it, sign-in goes on without it. Only the Files
view of the session can use the permission.

The writer saves the file in chunks instead when:

- The sign-in does not have the permission.
- The PDS answers that the blob is too large for it (`413`).
- The file is empty.

Chunks count toward the 48 MiB record budget of the Space. Blobs use only a
small part of it.

The writer checks for room, uploads the bytes, checks the CID and size in the
reply, and then creates the manifest. An upload that stops before the manifest
leaves no record. The PDS can remove those unreferenced bytes.

An existing manifest keeps its format. The same bytes with the same media type
are not uploaded twice, and old files are not changed.

To go back to chunks, stop asking for the permission in Inbox. Files that are
already blobs stay readable, also in the release before this one.

`TestFiles` in [the PDS tests](pds-tests.md) checks on every kind of PDS that
strangers and other accounts cannot read a blob, before and after the manifest
exists, and that the PDS takes a 35 MiB file.

### File data and PDSs

Files works on every PDS with Spaces, as Mail, Calendar and Contacts do.
`PrivateByteTransportQualified` turns file data on. While it is off, members can
only give the permission. The old list `privateByteQualifications` is still
accepted, and not used.

## Mail transport boundary

Mail and files use separate Space types, epochs, collections, schemas, grants,
and target validation. File bytes must stay in the configured file Space;
file operations cannot use a mailbox Space, mail grant, or mail provider
certificate. Provider privacy and recovery qualification remain separate
release requirements for the file profile.

## Records and limits

A file record has a stable actor-scoped `fileId`, a stable request-scoped
`operationId`, a deterministic `revisionId`, filename, MIME type, byte SHA-256,
size, private-byte reference, sorted parent revision IDs and optional `parentId`.
`parents` names revision ancestry; `parentId` names the containing directory.
Directories use MIME type `inode/directory` and zero bytes. Empty regular files
also use a zero-size manifest with no chunks and the SHA-256 of empty bytes.
A parent must be a live directory. Cycles, changes between file and directory,
duplicate sibling names and deletion of nonempty directories are rejected.
Concurrent heads remain explicit conflicts. The IDs are
SHA-256 values in the `file-`, `op-`, and `revision-` namespaces. A revision is
immutable. A write against an outdated set of parent heads fails with a
conflict; a caller can name all current heads to make an explicit merge.

Records use canonical JSON without unknown fields or alternate encodings. File
names are at most 255 bytes and cannot contain a slash, NUL, or line break.
MIME types are at most 255 bytes and cannot carry parameters. The default
limits share the transport's 35 MiB per-file ceiling and 48 MiB total record
source budget, including base64 bytes, manifests, metadata and retained history.
Base64 expansion makes usable byte capacity smaller than 48 MiB. The 10,000-file
count is only a guard; the source budget can fill after a few large uploads.
An enabled profile may lower limits but cannot raise them.

## Write, retry, deletion, and recovery

### Save and retry

1. Validate the target and request and check the complete current state.
2. Save the private bytes, then create the canonical metadata record.
3. Read the metadata and bytes back independently. The byte hash, size and MIME
   type must match before the writer reports success.

An exact retry reads back the original revision and returns it. Reusing the same
operation ID with a changed request produces a conflict.

### Reserve room for deletions

Uploads leave enough room for a deletion record for each live file in both
the metadata and provider record budgets. This applies to new chunks and file
metadata. A deletion on an older Space can use any room left under the current
limits.

A tombstone is an immutable deletion record that names the file's exact
current heads. Retrying the same deletion is safe. Recovery rejects a later
revision or changed head set for a deleted file.

### Recover metadata and read files

Recovery authenticates the full CAR and rebuilds the bounded metadata inventory
without decoding historical private bytes. Noncanonical metadata or an
incomplete inventory rejects recovery. Upload readback, exact retry and
download verify the selected file's bytes. Missing or corrupt bytes fail the
operation for that file.

The transport fetches a full authenticated CAR for each source read. It does
not fetch a separate CAR for each revision.

### Order requests for a target

One process runs mutations for the same target in order. Readers wait for that
process to finish the mutation before taking a snapshot. Production activation
requires a provider concurrency proof or another way to order writes across
processes.

### Report old bytes

The owner decided that the bytes of an old version, or of a deleted file, stay
for 30 days. Space Host can report what a cleanup would remove. It cannot
delete anything: there is no delete code, and the grant has no delete
permission. Turning deletion on needs a separate decision.

The report is off by default. Turn it on with the Nix option
`files.cleanupReport` or with `cleanupLedgerFile` in the broker configuration.
It works only with `perAccount`.

- Space Host makes the report when a member opens the file list. It uses the
  records it has just read and checked, and sends no extra request to the PDS.
- Bytes count as old when no current version of any file needs them. A chunk
  that another manifest still uses is not counted.
- File records hold no time. The 30 days start when Space Host first sees that
  the bytes are old, and restart if any other version used them since.
- That time is kept in a small local database that holds only hashes and times.
  If it is lost, the 30 days start again. Rows for a Space that nobody opened
  for 180 days are dropped.
- A damaged or missing byte record gives no report. A failed report never
  stops the file list.
- The log has only totals: `due` can go now, `waiting` is younger than 30 days.
  It names no member, Space or file.

Bytes that no file record names are left out, because a save may still be
running. Folders and empty files count only their small records.

### Retain orphan bytes

The service has no orphan-byte cleanup operation. Cleanup needs a provider proof
that the byte inventory is complete, target-bound, and private through retry,
rollback, and retained-credential cases. A tombstone never erases bytes a
reader already downloaded.

## Browser consent and deployment configuration

Configure `services.comail-spaces-broker.files` with the exact actor, PDS,
profile, Inbox issuer, assertion public key and existing Files return URL.
Alternatively, set `perAccount = true` and omit fixed identities. The admitted
Spaces account directory selects each actor’s PDS and
`email.atmos.filePersonal/private` Space. Host and Inbox derive the same
base64url SHA-256 profile ID from `files-account-v1\0<Space URI>\0owner-data`;
request input cannot choose a provider or profile.
The Nix module uses an independent encrypted files vault and systemd credential.
It leaves `privateByteTransportQualified` false by default. While it is false,
members can give the permission, and every data operation is refused.

`hierarchyWrites` defaults to false so readers can ship before folder and empty
file writes are enabled. New readers recover these records with the write gate
off. Keep these readers available once the new record format is written.

An authenticated `POST /files/api/v1/authorization` with `{}` issues a single-use,
five-minute browser ticket. `/oauth/files/tickets/<ticket>` starts the separate
OAuth flow, and `/oauth/files/callback/<profileId>` (one fixed ID with the
[shared client](mailbox-operations.md#the-client-address-on-the-permission-screen)) requires its host-only nonce
cookie before creating the exact private Space and promoting the grant. The
creation grant adds only `manage=create` to the four-collection read/create
grant; membership changes and Space deletion remain denied. Missing consent
returns HTTP 409 `authorization_required` once the private-byte gate is enabled.

[The PDS tests](pds-tests.md) cover sign-in, Space creation, saving, opening,
restart, deletion and privacy against real PDS software.
Remove the files configuration before restoring a build without this runtime;
retain the encrypted vault and source records for recovery.

## Personal HTTP contract

`fileapi.NewHandler` implements `/files/api/v1` for one configured actor and
file Space. `NewLazyHandler` verifies the request-bound assertion before opening
the vault or loading the authority. It requires a dedicated Inbox Ed25519 public
key and an exact-target `fileapi.Access`. Its `Verify` method uses
`calendarmembership.NewFilePersonal` for fresh read-only ACL checks with a
separate file grant, releasing each OAuth session lease before the source
operation begins. No calendar or mailbox grant is reused. The handler verifies an Inbox assertion
with audience `comail-space-host-files`, the configured issuer, actor, Space,
profile and epoch, plus the exact method, request target and body hash. Its
lifetime is at most 60 seconds. Browser request headers, query parameters,
unknown JSON fields and duplicate fields are rejected.

- `GET /inventory` returns `{actorDID, files}` with only current live revision
  heads, after complete metadata verification. A file with
  several canonical heads has several entries; clients must preserve that
  conflict and cannot silently choose one.
- `POST /put` accepts `{fileId, operationId, name, mimeType, bytes, parents, parentId?}`.
  `bytes` is standard JSON base64, including `""` for an empty file; `parents` is the sorted current revision-head
  set, including `[]` for a new file. To rename or move a file, leave `bytes` out:
  the new version then keeps the content of its one parent, and no content is sent or read. Existing canonical readback and exact-retry
  rules apply before returning the canonical file record. This is an operation
  receipt: an exact retry can return a historical revision after a later update
  or deletion. Refresh inventory before presenting live files; a receipt cannot
  restore a tombstoned file or replace newer heads.
- `POST /tombstone` accepts `{fileId, operationId, expectedHeads}` and returns
  `{deleted: true}` only after canonical readback.
- `POST /download` accepts `{fileId, revisionId}` and serves a verified current
  live head as an `application/octet-stream` attachment. It cannot select a
  provider, repository, collection, private-byte reference or historical head.

A save that does not fit gets HTTP 413 with one of these codes:

- `too_large`: the file is over 35 MiB.
- `upload_permission_needed`: the file does not fit in chunks. After a sign-in
  with the upload permission it does.
- `storage_full`: the Space has no room for more records.

Uploads and downloads are bounded to 35 MiB. Upload JSON allows the base64
expansion plus 1 MiB of control fields; other bodies are limited to 1 MiB and
JSON responses to 8 MiB. Every source operation has a fresh actor-only ACL
check before and after it. An ACL change after a write may prevent its
acknowledgment even though the append-only records landed; callers must retain
the exact request identity for recovery and retry. These checks cannot freeze
provider ACL changes or replace cross-process writer coordination.

The Inbox bridge and Bulwark adapter use this API for the existing Files screen.
Bulwark stages uploads in browser memory, then saves only through Host. It
verifies receipts and downloads, refreshes the live inventory after writes and
retains exact requests after lost replies. Folder copy and deletion are bounded
sequences of file operations; a partial operation resumes without claiming
atomic completion. Activated private storage denies alternate Stalwart file,
WebDAV and document editor writes. Public links and sharing have no contract.

## What is not supported

Sharing, public links, thumbnails, range downloads, WebDAV and document editing.
[The PDS tests](pds-tests.md) do not cover removed members of a Space, because a
file Space has only its owner.
