# Actor-private calendar Spaces

Shared calendar grants authorize only the shared policy, revisions and proposals.
Per-user settings need a separate audience: putting them in a member repository
inside the shared Space would still expose them to other readers of that Space.

The personal transport profile uses
`email.atmos.calendarPersonalPrototype` and its `.properties` collection. The
Space authority and repository writer must be the same actor DID. The Space key
and PDS origin are configured exact targets; request input cannot choose another
actor, Space, collection or host. The compatibility epoch describes the
experimental wire profile, not a hosted deployment or a provider certificate.

## Public community-calendar source preferences

### Linked event readback

An account-owned calendar snapshot may retain a `publicSource` object with the
original `community.lexicon.calendar.event` AT URI and record CID. The URI must
use a DID and equal the snapshot's immutable UID. The CID identifies a canonical
DAG-CBOR, SHA-256 record version. This reference does not prove that the public
organizer signed the private copy.

Linked snapshots require timestamped, owner-only history. They support timed
events without recurrence or participants. `POST /calendar/api/v1/subscriptions`
resolves the organizer DID to its current PDS, reads the exact public event and
verifies its canonical CID before creating a deterministic private copy. A retry
deduplicates by source URI. Supplying a later CID appends a verified organizer
refresh while preserving the private event identity. Recovery preserves the
source reference, and `includeMetadata=true` exposes it alongside event timestamps.
Ordinary create and update requests cannot claim or change a public source.
Cancelling the private copy hides it locally and does not publish a decline.

`POST /calendar/api/v1/public/rsvps` is the only RSVP publication path. It writes
one stable `community.lexicon.calendar.rsvp` record per actor and event with an
explicit going, interested or not-going status; updates use the read CID as a
compare-and-swap guard. `POST /calendar/api/v1/public/events` explicitly publishes
the selected timed event fields to `community.lexicon.calendar.event`. Neither
route reads private reminders or personal properties. Both use the account's
combined-login OAuth session with exact collection and action scopes, and verify
write responses through current-record readback after a lost response. Older
strict readers reject linked snapshots, so a compatible reader must remain
available while these writers are enabled.

### Importing many events

A PDS limits how much one account may write. The reference PDS takes 5,000
points an hour and 35,000 a day, and a new record costs 3. All Spaces of a member
count together, and a refused write counts too. An event is two records, so one
hour holds about 830 events. A host can choose other numbers.

`POST /calendar/api/v1/imports` takes `{events:[{requestId,event}]}` with up to
50 events, each as in a create request. It reads the calendar once and saves all
new events with one write, in the given order. The answer has one entry for each
event, `{requestId,status}`:

| Status | Meaning |
| --- | --- |
| `saved` | The event is in the calendar, from now or from before |
| `cancelled` | It was saved before and then deleted. `revisionId` names the deletion |
| `waiting` | The PDS takes no more for now. `retryAfter` has the seconds to wait |
| `invalid` | The calendar cannot hold this event |
| `full` | The calendar has no room for it |

The request ID decides the identity of an event, so a repeated import never makes
a second copy. `internal/writebudget` reads the `RateLimit` headers of every write
of the member, and an import stops while a quarter of the limit is still free.
So new mail and single saves go on. A PDS without these headers is used until it
answers 429.

### Event location

A shared calendar event can hold one optional `location` object with these keys
and no others:

- `name` is required. It has 1 to 500 UTF-16 units, no space at the start or
  end, no control characters, and no bidi embedding, override or isolate
  characters.
- `latitude` and `longitude` are optional, but they come together. Each is a
  decimal string such as `47.6` with at most 12 decimal places. Latitude is
  from -90 to 90 and longitude is from -180 to 180.
- `source` is optional and needs coordinates. It has at most 300 characters and
  is either `urn:atgeo:<dataset>:<kind>:<id>` or the AT URI of an
  `org.atgeo.place` record with a DID authority. It uses visible ASCII only.

Create requests and owner or editor updates can set the location. In an update,
`"location": null` removes it, and a missing key keeps it. Removing a location
that the event does not have is rejected. Two edits of the
location from the same base revision conflict, as two title edits do. A location
edit does not conflict with a time edit. Linked public events and recurrence
overrides cannot have a location. API events include `location` only when the
event has one.

`POST /calendar/api/v1/public/events` accepts the same optional `location`.
When it has coordinates, Host adds a `community.lexicon.location.geo` entry to
the public event `locations`. When it also has a source, Host adds a
`community.lexicon.calendar.event#uri` entry for that source. A location without
coordinates is rejected, because the public record has no shape for a name
alone. A publish request without a place leaves the
`location` key out; `"location": null` is rejected. A publish retry must send
the same location.

Rollback: after Host stores a revision with a location, an older Host that does
not know this field rejects that revision during recovery, and the calendar
does not load. Do not roll back past this change after a location is stored.
As with linked snapshots, every Host that reads these Spaces must run this
version before clients start to write locations. The Inbox calendar bridge
must also accept `location` before Host returns one, because Inbox rejects a
whole calendar response that holds a field it does not know.

### Source inclusion preferences

The source preference uses a separate `.sources` collection in the same
actor-owned personal Space. Its compatibility epoch is
`spaces-alpha-20261009-calendar-personal-sources-prototype-v1`. The source
OAuth profiles are separate from the reminder profiles: `ownerSourcesProfileId`
and `memberSourcesProfileId` must both be configured and distinct from every
other calendar profile. Each source grant requests `atproto` and exactly one
personal-Space grant for that actor, with `read` and `create` on
`email.atmos.calendarPersonalPrototype.sources`. The existing `.properties`
grant and writer remain restricted to `.properties`.

Without configured source profiles, the source catalog returns `404 not_found`.
Existing shared calendars and private reminders remain available.

`GET /calendar/api/v1/sources` returns one fixed source for the verified actor:
`{actorDid,state,sources:[{id:"atmo",type:"atproto-community-calendar",actorDid,includeHosted:true,statuses:["going","interested"],enabled}]}`.
The initial `enabled:true` default is available only after the source-specific
OAuth session, actor-only Space ACL and complete authenticated repository
inventory have been checked. `PUT /calendar/api/v1/sources/atmo` accepts
`{requestId,baseState,enabled}`. It appends an immutable revision and request
claim, then reads the complete authenticated inventory again before returning
the current catalog. `baseState` is `source-state-` followed by 64 lowercase
hex characters. An exact retry is acknowledged without another write; after a
later preference change, the retry response still reports current state. A
changed retry or stale state fails. `POST /calendar/api/v1/sources/start`
starts the existing OAuth ticket flow for the verified actor's
`owner-source` or `member-source` profile.

The source record stores only actor-private inclusion preferences. Public event
records remain in their original `community.lexicon.calendar` repositories;
the Host does not copy them into the shared Space or personal source history.
Source and reminder recovery verify the same complete signed CAR, recognize
both companion collections and project only their own validated record type.
Malformed records in either recognized collection fail recovery. The empty
source case requires a positive empty-inventory check between exact
unwritten-commit responses. Neither that check nor the OAuth grant provides
compare-and-swap against another concurrent writer.

The checked-in disposable-PDS fixture declares and accepts both `.properties`
and `.sources` for its synthetic personal Space, and tests that the records
coexist while remaining unreadable to the other actor. This does not qualify
the provider's deployed Space type, lexicon publication, real OAuth consent or
hosted configuration. Before enabling writers, the actual provider must accept
`.sources` under the fixed personal Space type, and source-capable readers must
be available for existing actor repositories. The current implementation does
not migrate or broaden an existing `.properties` profile or token. No production
Space, lexicon, profile configuration or deployment was changed for this
prototype.

The OAuth grant contains `atproto` and one exact personal-Space grant permitting
personal-Space reads and property-record creates. It grants no shared calendar access,
mailbox records, blobs, record updates/deletes or membership management. Callback,
resume and refresh validate that same grant. OAuth writes permit only append-only
creates at the configured actor repository and bind nonce retries to the checked
body bytes. Grant rejection retains the existing revoke-before-delete lifecycle.

Read credentials use a fresh signature key, the exact personal-Space subject and
the actor's independently resolved PDS. Recovery verifies one signed head check
and a CAR export that must carry that same commit, its actor-bound signature
and record index. Mailbox recovery still uses the stable
latest-commit/CAR/latest-commit sequence.
A commit signed for another actor or Space, or an index containing shared
calendar or mailbox collections, does not establish personal authority.
The alpha commit signature does not bind the repository hash. Recovery therefore
trusts the exact authenticated PDS source and cannot use an uploaded or offline CAR.

The property reducer stores actor-private base and occurrence assignments in
append-only revisions. Each write atomically creates a content-addressed revision
and a request claim. Recovery rejects missing claims, changed request identities,
missing causal parents, substituted content and records for another actor or
shared event. Independent fields merge; causal height and stable request
identity resolve concurrent same-field assignments without using wall-clock
time. Retries retain the accepted record bytes, parents and timestamp.
Record commitments encode JSON object keys in UTF-8 byte order, without HTML or
Unicode separator escaping; array order and bounded integer values are retained.
Independent Node readback checks the Go commitments, including Unicode keywords.

An explicit null occurrence assignment resets a property to its default.
Removing an occurrence assignment restores inheritance from that actor's current
base value. Private update time is monotonic and readback returns the later of
private and shared update time, retaining the shared sequence and creation time.
The personal Space key currently binds one configured shared event, with a
lifetime limit of 2,048 accepted private revisions per actor/event and no
compaction path. Exact retries do not consume another revision. At the limit,
existing history stays readable but new private edits get `413 storage_full`.

The alert profile stores display/email actions with bounded offset or absolute
triggers, fractional UTC acknowledgement times and bounded `relatedTo` relations.
Acknowledgement precision survives signed recovery. Stored snooze relations do
not schedule a notification; delivery and extension triggers remain unimplemented.
Compatible readers for these alert fields must precede writers.

The first write requires an authenticated empty inventory between two exact
unwritten-commit responses. There is no signed commit before this write, and
the empty-source capability does not provide compare-and-swap or exclude a
concurrent writer. Afterward, canonical recovery requires the signed source
capability and the complete revision/claim inventory.

The broker can bind separate owner-personal and member-personal OAuth profiles
in the existing encrypted calendar vault. Its optional `personal` configuration
pins the personal epoch, Space key and two opaque profile IDs, distinct from all
shared profiles. Public metadata and callbacks use the existing authorization
routes; there is no personal session-file fallback or membership-management grant.

The NixOS option `services.comail-spaces-broker.calendar.personal` defaults to
`null`, which omits the personal object and preserves the existing shared-only
configuration. When set, it requires `spaceKey`, `ownerProfileId` and
`memberProfileId`; `epoch` defaults to the pinned personal epoch. Optional
`ownerSourcesProfileId` and `memberSourcesProfileId` default to empty strings
and are omitted together unless both are configured. All configured profile IDs
must be distinct from each other and the shared profiles; the broker also checks
their canonical 32-byte encoding and exact Space key. Disabling `calendar.enable`
omits the entire calendar object, including personal settings.

The shared owner and membership reference options `ownerSessionIdFile` and
`membershipSessionIdFile` each default to `null`. The module omits an absent
legacy field and its `LoadCredential` entry. Genuine owner browser authorization
promotes session references into the separate encrypted calendar vault; those
references survive restart and take precedence over configured legacy files.
Until authorization succeeds, a missing durable reference denies access. A
configured legacy file remains a distinct runtime credential and is validated
as before. These settings do not substitute mail sessions or create grants.

Personal settings use the existing separate calendar vault. Provider Space setup,
exact OAuth consent, actor-only ACL checks and compatible readers remain
activation prerequisites. Configuring source profiles does not broaden reminder
grants or establish provider support for `.sources`.

Callback promotion requires current shared membership and consent, an exact
personal grant and fresh bounded provider ACL inspection. The read-only inspector
requires member-list read/write policies and rejects every foreign member entry,
even entries with both access flags false. It follows pagination to completion.
Inspection observes current configuration; it cannot lock an ACL against a
concurrent owner change or prove retained credential expiry.

Encrypted references are checked before OAuth resume or acquisition can invoke
rejected-grant cleanup. Retirement protects current and retained references in
all configured profiles for that actor, legacy shared references and accepted
member consent. Expired personal flows use the existing bounded request-driven
cleanup, without a timer or background worker.

When personal profiles are configured, the event API returns only the current
actor's private properties and occurrence assignments. Each operation checks
the actor-only provider ACL before and after authenticated recovery as part
of the shared membership and consent check. The event list reflects both the
private and shared revisions. Private changes leave the shared sequence alone.

The API returns `sharedRecurrenceOverrides` separately from the combined
`recurrenceOverrides`. An explicit `null` means there are no shared exceptions.
When editing the shared schedule, use the shared overrides so private settings
stay private and an explicitly empty set of shared exceptions stays empty.

A private assignment appears only while its original key names a current
occurrence that the shared schedule includes. Shortening the rule, shifting
the start, or excluding the occurrence can hide the assignment. The record
stays in private history and appears again if the original occurrence returns.
Private assignments add no recurrence dates and take no slots in the shared
100-exception limit.

`PUT /calendar/api/v1/events/<id>/personal` accepts a request ID, optional
recurrence ID, private-property patch and optional inheritance removals. An optional
`basePersonalRevision` rejects a stale private snapshot before writing. This is
a read-time check, not provider compare-and-swap. Input cannot select another
actor or change shared event fields. A write succeeds only
after authenticated readback contains both its revision and request claim, even
when the provider response was lost. An exact retry returns the accepted history
with its original base; a changed retry fails. Reader and writer grant failures select the exact actor's
personal authorization profile without exposing provider credentials.

`POST /calendar/api/v1/personal/start` issues an existing authorization ticket
for the verified actor. Callback validation checks shared access independently
of the private profile being promoted, then validates its exact grant and ACL.
The configured broker advertises `mayUpdatePrivate` only after private recovery
passes. Inbox forwards exact actor-personal tickets and updates through its
existing live per-DID Groupware decision. Its JMAP adapter separates private
write state from shared revision and sequence, rejects mixed shared/private
commands before a write, and strips private projections from shared mutations.
Bulwark uses its existing reminder controls and occurrence scope dialog, with
private edit rights independent of shared body or RSVP rights. Empty optional
reminder fields are omitted on the wire; actual acknowledgements are retained.
These application contracts do not establish hosted activation or alert delivery.

The pinned reference PDS also permits a broad account credential to append to
that account's own repository under another actor's Space URI. Its write API can
acknowledge that orphan write even when the Space authority rejects the writer
notification. This does not grant a private read credential or permit changing
the owner's repository. An API write receipt alone therefore does not prove
canonical acceptance or provider-wide write denial. Exact personal OAuth scope,
actor-only source targets and independent authenticated readback remain required;
the application must never import another actor's orphan repository.
The separately maintained two-PDS proof independently evaluates the Go-generated scopes with
the pinned provider's permission evaluator: `read` includes the `read_self`
permission used by Space configuration/member-list inspection, without granting
management operations. Provider writes still use disposable broad account
credentials in that proof. It covers actor-private API component writes, lost
responses, retries and independently checked inventories. Its shared-consent
bootstrap check uses the owner lane with synthetic consent storage; it does not
qualify invited-member consent through the provider. Neither the scope evaluator
nor the broker's synthetic OAuth tests establish real provider OAuth issuance,
browser consent or hosted activation.

The model keeps `keywords`, `color`, `freeBusyStatus`, `useDefaultAlerts` and
`alerts` private, including occurrence overrides. Other members start with their
own defaults. Private edits do not increment shared sequence or append shared
revisions.
These requirements follow [JMAP Calendars section 5.4](https://www.ietf.org/ietf-ftp/internet-drafts/draft-ietf-jmap-calendars-32.html#section-5.4).

Application access continues to require the existing live per-DID Groupware
decision. Personal consent uses the existing PDS authorization flow and Bulwark
calendar controls. This profile adds no screen or entitlement flag.

The separately maintained browser fixture provisions separate actor-only Spaces and checks
actual owner/member personal OAuth, actor isolation, lost-response retry and
broker recovery. In Bulwark mode, it also checks a private occurrence reminder
through the existing editor and reload. This mode finishes before subsequent
member-removal and expiry checks; those remain in the ordinary fixture mode.

Compatible readers must ship before private writers. Disabling a writer or
reverting a client cannot erase accepted property records. Recovery must verify
the exact actor/Space, source history and effective base/occurrence values before
reenabling writes. Synthetic tests do not establish hosted activation, retained
credential expiry or full client conformance.
