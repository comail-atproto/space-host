# Personal contacts in Spaces

## Space and consent

The contacts profile stores one actor's address book in an actor-owned private
Space. New address books can use
`at://<actor DID>/space/email.atmos.contacts/<key>` with the explicit
`spaces-alpha-20261015-personal-contacts-v1-jscontact-rfc9553` epoch and the
`email.atmos.contacts.contact` and `.operation` collections. Set the matching
contacts epoch before requesting the separate, exact read/create grant.

The prototype contacts profile held only disposable test data and is no longer
accepted. Clients must request the permanent namespace and its exact grant.
Namespace publication and provider qualification still apply.
`lexicons/email/atmos/contacts.json` declares the exact two-collection Space;
`filePersonal.json` declares the separate file Space. Both remain alpha drafts.
Publishing either declaration under the `email.atmos` authority is a separate
reviewed operation; a checked-in file or a fixture registry entry is not public
publication.

## Contact revisions and limits

Each contact has a stable `urn:uuid` identifier in its JSContact `uid`. Contact
create, update and delete actions append immutable revisions. A delete revision
contains only the stable ID and remains in history, so recovery cannot restore
the deleted card. Earlier card contents remain in the append-only history after a tombstone.
A request claim binds a retry to the original operation and content. A stale base state returns a conflict.

The profile stores RFC 9553 JSContact Card objects and requires Card version
`1.0` and a stable `uid`. It retains card properties as JSON, including group
members as address-book data. `photo`, `photos` and `media` are rejected.
Webmail keeps a contact's photo in the extension property `comail.at:photo`, as
a `data:` URI of at most 8 KiB with a JPEG, PNG or WebP picture, and at most 2
MiB of photos in one address book. Space Host stores it like any other extension
property and does not look inside. Keep accepting it: earlier versions of a card
stay in the history, and one refused version makes the whole address book
unreadable. For the same reason `media` cannot simply be allowed later: a release
before that one could not read a book that has it.
Field-level JSContact conformance and vCard round-trip remain unqualified.
Shared-book access and native CardDAV remain unsupported.

Cards are capped at 64 KiB, one address book at 2048 live contacts, and the
answer with the whole book at 8 MiB. A tombstone does not use a live-contact
slot. The complete history may take 15 MiB, keys included and with room kept to
delete each live contact: about 6,600 changes for a book of 2,000 short cards. A
write that would exceed one of these limits is refused with `413 storage_full`
before it reaches the provider. Deletions go on. Reading does not apply these
limits, only those of the
[export](architecture.md#calendar-and-address-book-limits).

## Erasure and compaction

The current profile has no erasure or compaction consent. A future maintenance
profile must be separate from the normal read/create grant and limited to these
two collections. It must create and recover a bounded snapshot before deleting
only the card revisions that the snapshot supersedes. The retained operation
claim must make a lost reply and retry idempotent. The provider's atomic batch
does not have a compare-and-swap precondition, so an independently held normal
grant can race that deletion. Do not activate maintenance compaction until the
pinned provider offers a safe precondition or documents an equivalent guarantee.
Deleting a record removes the current provider record. It does not promise to
erase provider backups or replicas.

## Writes and concurrent changes

`PersonalContacts.Apply` writes the revision and request claim through the
existing create-only Spaces transport, then reads and validates the complete
authenticated repository again. It acknowledges only when both exact records
are present in that recovered history. Lost write replies are resolved by the
same readback. A process-wide lock orders writes for the configured Space. Independent Host
processes can still create a fork because they share no provider compare-and-swap. Recovery
keeps the fork readable with sorted heads. The next accepted write joins up to
64 heads into one revision. For concurrent sibling operations on one contact,
revision ID order selects one projection: the first sibling create supplies the
card, while a sibling delete wins over updates or another delete. Both source
records remain in history. A create causally after another create, or an update
causally after a delete, remains invalid.

The personal-only HTTP handler exposes `GET /contacts/api/v1/book`,
`POST /contacts/api/v1/apply`, and `POST /contacts/api/v1/rebuild`. Apply takes
the existing `ContactRequest`; all successful routes return the configured
actor and address-book ID, the recovered state, and live `{id, card}` entries.
Successful apply responses also identify the exact verified `acceptedRequest`.
An exact retry can confirm an earlier save even after another edit or deletion;
the returned book still reflects the current recovered history. Book reads and
failed requests do not carry acceptance. Inbox must support this response field
before these Host and client builds are used for contacts.
The handler rebuilds from the authenticated source on reads and after writes.
Its short-lived EdDSA assertion binds the issuer, owner DID, Space, profile,
address book, pinned epoch, method, request URI, and body digest to the
`comail-space-host-contacts` audience. Requests cannot add a query or choose a
target. Assertion IDs are not retained; an identical captured request can be
replayed until its assertion expires, at most 60 seconds after issuance. Writes
remain idempotent through their immutable request claims. JSON requests are limited to 128 KiB and book responses to 8 MiB.

The broker mounts the handler only when its optional `contacts` configuration
is present with `enabled: true`. Configuration binds `actorDid`, `pdsOrigin`,
`spaceKey`, `epoch`, `profileId`, `addressBookId` and `inboxIssuer` to one source.
Its `vaultFile`, `vaultKeyFile` and `inboxAssertionPublicKeyFile` must be
separate absolute paths, distinct from mail and calendar credentials. Set
`returnUrl` to the existing Contacts screen (`https://comail.at/en/contacts` or
its matching Inbox URL) to use browser consent. The Nix module exposes this mode
under `services.comail-spaces-broker.contacts`, disabled by default, with its
own encrypted vault and systemd assertion-key credential.

With `perAccount = true`, omit the fixed actor, provider, book, Space key and
profile. The admitted Spaces account directory selects the actor’s PDS and
`email.atmos.contacts/personal`; the address-book ID is `personal`. Host and
Inbox derive the same base64url SHA-256 profile ID from
`contacts-account-v1\0<Space URI>\0owner-data`. Each actor still gives separate
contacts consent. An unverified assertion subject selects only an admitted
account; its child handler verifies the complete signed request before vault or
provider access.

A signed `POST /contacts/api/v1/authorization` with `{}` issues a five-minute,
single-use browser ticket. Inbox constructs the URL from its configured Host
origin. The browser redeems `/oauth/contacts/tickets/<ticket>` and receives a
host-only nonce cookie scoped to contacts. OAuth metadata is available at
`/oauth/contacts/client/<profileId>/metadata.json`; the callback at
`/oauth/contacts/callback/<profileId>` verifies that cookie and the exact actor
before creating the private Space and promoting the grant in the encrypted
vault. With the [shared client](mailbox-operations.md#the-client-address-on-the-permission-screen),
the callback has one fixed ID for all members. The grant permits read/create in
the two contacts collections and creation of only the configured Space. It cannot change membership or delete the Space.
Mail, calendar and files credentials cannot authorize this profile.

Initialization is lazy: the broker checks the request shape and signed Inbox
assertion before opening the vault. A missing browser grant returns HTTP 409
`authorization_required`; stale edits remain ordinary conflicts. A contacts
initialization failure leaves mail available. An existing installation can
instead omit `returnUrl` and supply a pre-provisioned `sessionIdFile` with the
exact contacts-only read/create grant. Browser mode rejects that legacy session
reference to require its separate consent.

The existing Contacts screen uses PDS as its sole writer when its bridge is
activated. Provider failures never select another writer. Hosted-provider
qualification remains required before deployment activation. This path creates
native PDS books; it does not transfer an existing Stalwart address book.

The Go tests use synthetic signed repository CARs and fake provider transport.
Reference-provider and browser qualification is maintained separately. It must
cover owner create/update/delete, retries, signed-CAR recovery, and
unauthenticated, foreign-actor and foreign-Space denial. The public Go tests do
not establish hosted-provider readiness, durability, vCard/CardDAV round trips,
or credential removal timing. Production configuration and hosted receipts
belong outside this source tree.
