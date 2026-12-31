# Architecture

Space Host bridges Comail and a member's private AT Protocol Space on their personal data server (PDS). See [docs/mailbox-operations.md](mailbox-operations.md) and [README.md](../README.md#building-and-deployment) for runtime operations and releases.

## Authority boundary

The PDS stores original RFC 5322 message bytes, delivery/integrity metadata, folders, flags, keywords, drafts, sent copies, tombstones, and per-folder IMAP `UIDVALIDITY`/UID records.

In PDS-only mode (`webmailBackend=pdspace`), Inbox reads the PDS directly and Relay sends outbound mail ([Inbox delivery](https://github.com/comail-atproto/inbox/blob/main/docs/pds-mail.md#pds-only-delivery-and-smtp-submission)). In Stalwart mode, Stalwart serves a rebuildable JMAP/IMAP copy and queues outbound SMTP mail. Production uses the official Spaces v3 transport; see [legacy v2 contract](#legacy-v2-provider-contract) for retired mutable-record proofs.

## Official Spaces v3 transport

[`internal/providers/officialspaces`](../internal/providers/officialspaces) writes with a member OAuth credential scoped to the exact target, sending `validate=false` while enforcing strict application validation ([`internal/mailboxstate/application_validation.go`](../internal/mailboxstate/application_validation.go)) before writes and during recovery (rejecting duplicate, unknown, or null fields and verifying expected URIs, DAG-CBOR CIDs, and raw SHA-256 blob CIDs). Reads exchange a fresh delegated DPoP Space credential per operation and verify the signed PDS commit rather than trusting unauthenticated pagination.

### Snapshot verification and recovery

Source reads resolve the member DID, pin the PDS origin, exchange a scoped credential, and verify the signed commit before reusing a cached snapshot (matching reader DID, target, revision, and LtHash digest) or streaming a fresh CAR export. CAR verification checks ordered roots and blocks, canonical DAG-CBOR, CIDs, record types, signature, MAC, and byte/item caps, binding the result to origin, Space, repository, epoch, revision, and roots.

For a full Spaces STAR export, each attempt has up to two minutes to download
and verify the archive, subject to the caller's deadline. The worker accepts
up to 100,000 records and 64 MiB of encoded record data. The export and worker
output also have separate limits of 512 MiB and 100 MiB, respectively. These
limits count repository records, which can include several records per message.

### Calendar and address book limits

Each change to a calendar or an address book appends two records, and nothing is
removed. Reading accepts what one export carries (100,000 records, 64 MiB).
Writing stops at 15 MiB of keys and records, because an export above 16 MiB
takes the slow verification path, which does not finish within a request. That
total includes room to cancel each event or delete each contact, so those writes
still work when others are refused with `413 storage_full`. A calendar also
stops at the size of the event list that Inbox reads (2 MiB, about 2,300 short
events, cancelled ones included). A calendar of 1,000 events has room for about
6,500 changes. At these limits one read takes about one second of CPU time and
300 MiB of short-lived allocations.

### Records that cannot be read

A newer release, or another app with write access, can store records that this
version does not know. The signed export is verified with them. Then a mailbox
leaves out what it cannot read or verify, and shows the rest. Records are only
ever added, so the unreadable ones stay as they are. The broker logs the number
of left out records when it changes, without a name or content
(`unreadable records left out`).

Mail must stay visible. A message or folder keeps the longest part of its
history that verifies, so mail can show with earlier flags or in an earlier
folder. Two live folders with one name both stay, and the one with the higher ID
shows a number after its name. Live mail whose folders are all deleted shows in
the Inbox. A submission is left out as a whole, because an incomplete journal
could send mail twice. IMAP identities stop at the first one that cannot be read.
Group mailboxes refuse unknown collections. A list row whose content is missing
on the PDS stays in the list with a blank summary, and a message too large for a
summary gets a short one. Content that does not match its record is never shown.

Some cases still refuse the whole store: a bad signature or export, a record
that belongs to another actor or Space, and a mailbox without its standard
folders.

Metadata-only listings use the [inventory API](mailbox-operations.md#read-mailbox-inventory). Full byte-complete recovery verifies operation claims, folder/message revisions, and all 7 standard folders, downloads every referenced message blob under one scoped credential with matching pre/post signed head checks, validates bytes with `mailbox.ValidateStoredMessage`, and seals the result (capped at 64 MiB of unique message bytes in memory).

The SQLite projector accepts only that sealed capability, writing the 7 canonical folders and live message versions to a new `0600` database path (omitting superseded versions and tombstones, and cleaning up database/sidecar files on error).

### Initializing a mailbox

Only an authenticated response proving an unwritten repository after a new grant lets the broker create the 7 standard folders with deterministic revision/claim pairs and verify a fresh snapshot. Partial or corrupt sources never trigger repair writes, and read/capability calls never initialize a mailbox.

## OAuth session boundary

Interactive browser logins check OAuth subject, issuer, and mailbox access and consume a one-time session nonce (handle changes succeed when the handle still resolves to the admitted DID and PDS; stored grants alone never sign in a browser). See [browser sign-in and callback](mailbox-operations.md#browser-sign-in-and-callback).

## Official v3 production credential boundary

Member OAuth sessions stay in the encrypted vault: writes use member OAuth, reads use delegated Space credentials, and `/authority/v3/*` requires both explicit enablement and a separate bearer token. Admission verifies live scoped access or checks an operator-pinned certification SHA-256 digest and owner-only evidence file.

## Data model

Official v3 appends immutable messages, state/folder revisions, and operation claims; readers reduce revisions and detect competing heads:

- `email.atmos.message` (v1, immutable): `rkey` is a versioned SHA-256 over recipient DID, stable source key, and canonical bytes; stores blob link, hash, size, initial mailbox, optional delivery timestamp (omitted on legacy imports rather than trusting `Date` headers), and optional threading metadata.
- `email.atmos.messageState` (v0, experimental mutable interface): folder IDs, JMAP keywords, IMAP delete-pending/tombstone flags, logical revision, and optional single-folder migration UID metadata with prior-CID CAS.
- `email.atmos.folder` (v0, experimental mutable interface): deterministic hash `rkey`, name, optional role, `UIDVALIDITY`, and revision.

## Delivery transaction

[`internal/authorityv3/official_engine.go`](../internal/authorityv3/official_engine.go) validates recipient DID and folder placement, fingerprints `(recipient, sourceKey, bytes)`, uploads the blob, atomically creates the message, state revision, and operation claim, and verifies readback bytes and state before returning a receipt (idempotent retries return the original receipt without resurrecting deleted mail).

In the reference SMTP handoff model, the MTA receives `250` only after target resolution, encrypted spool persistence, blob upload, atomic record creation, and readback hash verification succeed; otherwise `451` leaves retry ownership with the sending MTA.

## Legacy v2 provider contract

Retired HappyView and patched-`rsky` experiments exercised 5 operations (`createSpace`, RFC 5322 blob upload, atomic `applyWrites`, CID compare-and-swap updates, and scoped `listRecords` + `getBlob` rebuilds). HappyView paired ordinary-PDS DID/OAuth with a separate local Space host and is retained only for historical recovery.
