# Architecture

Space Host runs the broker between Comail and a member’s private Space on their
personal data server (PDS). Start here for the storage and verification model.
For configuration, API capabilities and rollback procedures, see
[mailbox operations](mailbox-operations.md) and the [release guide](../README.md#building-and-deployment).

## Authority boundary

The PDS holds the original RFC 5322 message bytes, delivery identity and
integrity metadata, folders, flags, keywords, moves, drafts, sent copies, and
tombstones. The broker stores each folder's IMAP `UIDVALIDITY` and its message
UIDs in the PDS so they survive a rebuild.

In PDS-only mode (`webmailBackend=pdspace`), Inbox reads the PDS directly and
Relay delivers outbound mail. In Stalwart mode, mail clients use a rebuildable
Stalwart copy for JMAP and IMAP, and Stalwart queues outbound mail. Inbox can
accept a message before the copy catches up. See
[Inbox delivery](https://github.com/comail-atproto/inbox/blob/main/docs/pds-mail.md#pds-only-delivery-and-smtp-submission).

The deployed broker uses the official Spaces v3 transport. The older v2
experiments used mutable records. Read the [legacy contract](#legacy-v2-provider-contract)
when interpreting an old proof or migration record.

## Official Spaces v3 transport

The [official client](../internal/providers/officialspaces) is pinned to the
reviewed Spaces alpha. A write uses a member OAuth credential for the exact
target. It can upload an RFC 5322 blob and submit an atomic batch of creates.
The client asks the provider to use `validate=false` for Comail’s schemas.
Comail [validates each record](../internal/mailboxstate/application_validation.go)
before sending it and checks the complete record set again on recovery.
Validation rejects duplicate, unknown and null fields and checks the record key
and required fields. A successful write must return the expected member record
URI and a valid DAG-CBOR CID without a provider validation status. Blob
receipts and downloads must match their raw SHA-256 CIDs.

Reads acquire a fresh delegated DPoP Space credential and discard it after the
operation. Paginated record and blob listings are useful for diagnostics but
can span different commits. The recovery reader checks the current signed commit on the member’s PDS.

### Snapshot verification and recovery

#### Verify the source repository

For a fresh source read, the client resolves the member’s DID, checks the PDS origin and
gets a fresh scoped credential. It verifies the signed commit before it can
reuse a snapshot. Reuse requires the same reader DID, exact target, revision
and LtHash digest. Otherwise the client fetches the CAR (an archive of
repository blocks) and checks the commit again. The revision and digest must
match before, during and after the download.

The client verifies the ordered CAR roots and blocks, canonical DAG-CBOR,
CIDs, record types, signature and MAC. It consumes the entire stream and
enforces byte and item limits. The verified result is bound to the origin,
Space, member repository, epoch, revision and both CAR roots. A saved CAR
alone cannot prove who authored the mailbox.

For a full Spaces STAR export, each attempt has up to two minutes to download
and verify the archive, subject to the caller's deadline. The worker accepts
up to 100,000 records and 64 MiB of encoded record data. The export and worker
output also have separate limits of 512 MiB and 100 MiB, respectively. These
limits count repository records, which can include several records per message.

#### Verify the message bytes

Recovery accepts only this verified snapshot. It checks the operation claims
against their immutable versions, follows each folder and message revision,
and verifies all seven standard folders. The CAR contains references to blobs. The [inventory API](mailbox-operations.md#read-mailbox-inventory) can list metadata without a full content recovery.
To recover message content, the reader must fetch each selected blob from the
same target and check it with `mailbox.ValidateStoredMessage`.

The byte-complete recovery constructor takes only the pinned official client;
it performs a fresh source read and reduction internally, derives every
immutable message-version CID, and downloads each unique blob under one scoped
credential. Fresh signed latest-commit reads before and after the blob batch
must still equal the source revision and LtHash, and the member DID must still
resolve to the exact PDS origin before authentication. Every referencing
message record is byte-validated. The in-memory result is
closeable, redacted, sealed, and capped at 64 MiB of unique message bytes;
larger recovery requires a separately reviewed encrypted streaming/spooling
design before activation.

#### Write the SQLite projection

The official v3 projector accepts only that sealed byte-complete capability.
It creates a SQLite database at a new absolute path with mode 0600.
It writes the seven canonical folders and each live state’s selected immutable
message version, omitting superseded versions and tombstones. On failure it
removes the database and its SQLite sidecar files. Its semantic manifest is stable
across equivalent source visitation order and persisted-PDS restart. This is a
recovery proof target; it does not claim that a destroyed Stalwart instance has
yet been rebuilt and queried through JMAP/IMAP.

### Initializing a mailbox

After the broker saves a new grant, it checks the existing mailbox source.
Only an authenticated response identifying an unwritten repository lets it
initialize the seven standard folders with deterministic revision and claim
pairs. It then verifies a fresh snapshot. A partial, corrupt or unreadable
source does not trigger repair writes. Reading a snapshot or checking
capabilities cannot initialize a mailbox.

## OAuth session boundary

Inbox starts an interactive browser login. The broker checks the OAuth subject,
issuer and mailbox access. Completion consumes a one-time nonce for that browser
session. A member who changes handles can still sign in if the handle resolves
to the expected DID and PDS. A stored grant alone cannot sign in the browser.
See [browser sign-in and callback](mailbox-operations.md#browser-sign-in-and-callback)
for the flow and error responses.

## Official v3 production credential boundary

The broker keeps member OAuth sessions in its encrypted vault. It lends a
credential for a specific target and operation. Writes use member OAuth;
reads use a delegated Space credential. Both the API and its bearer token
must be configured before the broker exposes `/authority/v3/*`.

In live-check mode, admission verifies scoped access to the member’s exact
mailbox and reports no certificate digest. An operator can instead configure a
pinned certificate and its owner-only evidence file. Enabling the HTTP surface
alone gives no assurance about a Relay binding, hosted conformance, or recovery
in a particular deployment.

## Data model

The official v3 writer appends immutable messages, revisions and operation
claims. A folder move or flag change adds a record. Readers reconstruct the
current state from its revisions and check for competing heads. The message
format below carries the bytes by reference. The mutable v0 formats below
describe the earlier repository interface.

### `email.atmos.message` v1

Immutable. The rkey is a versioned SHA-256 delivery fingerprint over recipient
DID, stable source identity, and canonical bytes. The source identity prevents
distinct entries with identical bytes from collapsing. It contains the blob reference, byte hash and size,
initial mailbox, optional delivery timestamp, and optional RFC 5322 threading
metadata. Legacy SQLite imports leave delivery time absent rather than inventing
one from the untrusted message `Date` header.

### `email.atmos.messageState` v0

Mutable and deliberately experimental until provider CAS tests pass. It holds
folder IDs, JMAP-compatible keywords, IMAP delete-pending state, tombstone
state, a logical revision, and an optional single-folder migration identity
(`uid`, `uidValidity`, `modSeq`). Multi-folder JMAP entries receive stable
per-folder identities when a projection is rebuilt. Updates require the prior record CID.

### `email.atmos.folder` v0

Mutable and experimental. Folder rkeys are deterministic hashes of the
case-preserved source collection name. The record holds name, optional role,
UIDVALIDITY, and revision.

## Delivery transaction

For a new delivery, the [v3 store](../internal/authorityv3/official_engine.go)
checks the recipient DID and folder placement, then fingerprints the message
using its recipient, source key and bytes. It uploads the blob and creates
the message, its state revision and its operation claim in one record batch.
Before returning a receipt, it reads the stored bytes and checks the resulting
folders, keywords and delete-pending state. An exact retry returns the receipt
without undoing a later deletion.

### Original SMTP handoff design

The lab used the following sequence to specify who owns a retry. The broker’s
storage tests cover only the part that saves and verifies the message.

1. Resolve recipient to an exact `(DID, PDS epoch, space URI, repo DID)` target.
2. Persist an encrypted per-recipient transaction spool entry.
3. Upload the RFC 5322 blob.
4. Atomically create immutable message and initial state records.
5. Verify the committed record and blob hash.
6. Return SMTP `250`; otherwise return `451` and leave retry ownership with the
   sending MTA.
7. Project asynchronously and idempotently.

No accepted message silently falls back to SQLite or another provider.

## Source migration

Migration reads either a consistent legacy Comail snapshot or a closed
one-account Vandelay archive in immutable/query-only mode. It streams live
messages without writing mail content to an intermediate manifest:

1. enumerate folders and non-expunged messages for one exact DID/space;
2. validate JSON columns, sizes, hashes, and RFC 5322 presence;
3. create folder records;
4. upload each blob and create its message/state pair idempotently;
5. rebuild into a fresh projection target;
6. compare source and destination fingerprints, flags, folders, and stable IDs;
7. emit redacted evidence.

The source snapshot is never modified or deleted. Promotion, if ever approved,
would keep it as a rollback artifact under the existing retention policy.

## Legacy v2 provider contract

The retired HappyView/rsky experiments tested five operations:

1. create or discover an exact mailbox space;
2. upload one RFC 5322 blob into the authenticated user's repo;
3. atomically create records with `applyWrites`;
4. update mutable records using CID compare-and-swap;
5. list records and fetch only blobs referenced by that exact space.

Full rebuild requires only authenticated `listRecords` and `getBlob`. Oplog,
CAR export, and notifications are certified accelerators, not correctness
requirements.

In that experiment, the unmodified rsky revision did not satisfy operation 3 for records which
reference blobs. The lab’s pinned patch verified and promoted referenced
blobs before the record transaction. A regression test checked that rejected writes left no record. Only that patched revision qualified for writes.

### HappyView compatibility provider

For the own-PDS experiment, the user's ordinary PDS provided DID resolution and
AT Protocol OAuth while a pinned local HappyView instance provided the separate
permissioned space host. This does not claim that the ordinary PDS stores the
mailbox.

HappyView's standard blob upload proxies to the ordinary PDS, while its space
records live in the HappyView database. Therefore the compatibility provider
does not use native blobs for canonical email. It divides each message into
384-KiB `email.atmos.blobChunk` records in the private mailbox space, binds them
to an `email.atmos.blobManifest`, and uses an `email.atmos.blobIndex` to resolve
the manifest CID exposed through the repository abstraction. Every chunk and
the reconstructed message are verified with SHA-256 and bounded at 10 MiB.

This experiment exercised migration and rebuild with the chunked representation.
The current broker does not ship the HappyView adapter.

### Earlier browser authorization flows

The earlier provisioning/steady profile used two separate browser authorizations. A
one-time provisioning grant is bound to the exact authority DID and exact
mailbox key and carries only `action=read&manage=create`. It explicitly
freezes the declaration's exact five collections because the alpha otherwise
expands an omitted collection set to those declaration defaults. Those
collections add no record-write action; wildcard, create, update, and delete
record actions remain absent. The grant creates or reconciles a
member-list/open-app space, proves that the fresh space has zero explicit
members (the owner is implicit), then revokes both OAuth tokens and deletes the
encrypted local session before reporting success.

In this profile, the steady grant is separately bound to that exact DID and key. It carries
only `read` and `create` over the five append-only mailbox collections plus a
`message/rfc822` blob scope. It has no wildcard, update, delete, or space
management permission. Refresh is fail-closed because provider-normalized
replacement scopes cannot be independently verified; an expired or invalid
token requires interactive reauthorization.

OAuth discovery, token exchange, refresh, and authenticated XRPC calls use one
operator-pinned origin. HTTPS addresses are resolved once, private/link-local
answers are rejected, proxies are disabled, TLS uses the original hostname,
and redirects are refused. The callback is an exact IPv4 loopback URL.
Session and pending-flow state are stored in an AES-256-GCM file with a
separate 32-byte key; both files and their directory are private and updates
are fsync/rename atomic under a cross-process lock. The production adapter
never receives or persists these browser OAuth credentials.

Explicit steady-session cleanup revalidates the exact DID, origin, space key,
and grant before acting. It confirms remote revocation of both access and
refresh tokens before deleting encrypted local state. If remote revocation is
not confirmed, the encrypted session is retained for a bounded retry rather
than discarding the only remaining revocation handle.

The retired HappyView proof used HappyView's own OAuth flow against the user's current
PDS. Its signed HttpOnly dashboard cookie is captured through a random one-use
URL on a second exact IPv4 loopback port (cookies are host-scoped, not
port-scoped), then stored create-only with mode 0600. Provider requests disable
proxies and redirects and refuse any non-loopback destination.

## Legacy compatibility service-grant boundary

In the retired HappyView design, the adapter did not retain the lab browser OAuth session. The
space owner granted the published adapter `did:web` identity write membership
in one exact private mailbox space. The adapter signed a provider-audience and
XRPC-method-bound ES256 service JWT with a 60-second lifetime for each request.
There is no refresh token: membership is the durable provider-owned grant, and
removing or downgrading it makes the next target verification fail closed.

The relay binding ledger supplies a credential-free
`(DID, provider, epoch, origin, repo, space, certificate)` tuple. The adapter
admits it only when provider, epoch, origin, and certificate equal the globally
certified HappyView registration, the space URI is the exact mailbox space for
the same DID, and live provider responses prove both owner-only private policy
and exactly one resolved `write` membership for the configured adapter service
DID. Read-only, missing, duplicated, or revoked service membership fails before
the adapter exposes mailbox capabilities. Target mismatch is rejected before a
provider call. Successful resolution is intentionally not cached, so grant
revocation, downgrade, and space-policy drift take effect on the next operation.

## AT Protocol spec baseline

The [spec baseline](atproto-spec-baseline.md) records the stable upstream revision, schema evolution rules and the separately pinned Spaces alpha. The [OAuth compatibility guide](atproto-compatibility.md) covers discovery, nonce handling and token responses.
