# Mailbox operations

Use this reference when configuring Inbox sign-in, consuming the broker API, or preparing a rollback. The [README](../README.md) covers local setup and releases.

## Admission and consent

Space Host stores mail as access-controlled plaintext on the member’s PDS.
To expose the official v3 API, enable `services.comail-spaces-broker.authority.enable`
and supply a distinct bearer token in `authority.tokenFile`. The broker mounts
the routes under `/authority/v3/`. Relay binding is a separate step.

At login, the broker resolves the OAuth-verified DID and PDS, obtains a
credential scoped to that mailbox and reads its authenticated metadata.
A member can use any compatible PDS. If the broker cannot read the Space,
login fails. Operators who require provider certification can
[pin the evidence](#pin-a-provider-certificate).

A new member gets one consent screen. It proves who they are and sets up the
mailbox, so nothing asks for their identity first. Until they finish it, the
broker keeps their account in memory for up to 31 minutes and saves nothing.
It keeps the newest 1,000 unfinished sign-ins, and none uses a place of the account
limit. After a restart, a member in the middle of their first sign-in starts again.

### Mailbox consent

One OAuth consent lets the broker identify the member, create their exact
private mailbox Space (normally `email.atmos.mailbox/primary`), store RFC 5322
blobs and append records. A new grant covers nine collections. Five hold
messages, folder history and message-state history. Three track send attempts
and their outcomes. The ninth stores IMAP identities.

The grant retains `manage=create` for that Space key. It grants no permission
to change members, delete the Space or write to another key. Older steady
grants keep their original access for delivery and refresh. A fresh login
uses the combined grant. A group host returns the combined grant as separate
record and management scopes; the broker joins them again. See the [scope definitions](../internal/oauthclient/spacescope.go).

### Store mail for an Atmosphere Group

Create a private `email.atmos.mailbox` space on the group's host and configure
its role grants there. Set `groupMail = true` on the broker account with that
group DID, host and space key. Enable the official-v3 authority and use a
live-checked account with no personal provider certificate. Keep the existing
operator onboarding bearer and configure the account's OAuth metadata paths.

Start version 1 of the operator onboarding flow. A group administrator approves
the exact writer grant. The broker verifies the existing policy, stores the
grant and initializes the folders. Inbox pins the provider ID
`official-spaces-transport@atgrp-inbox-mailbox-v1` for this account.
A trusted onboarding client can also admit a group without editing the account list.
After it verifies the administrator and the private space, it sends a version 1
start request with `groupMail: true`, the group DID and its verified PDS origin.
The broker uses the group’s `primary` mail space and returns the browser to
`/account/group-mail` after storage consent. A personal mailbox and a group
mailbox cannot share an admission. If the host revokes the writer when an
administrator leaves, another administrator can authorize a replacement writer.

Members authorize reads through Inbox using their own group-account grants.
Disabling the group address in Inbox stops routing and preserves previously
stored messages.

### When a group DID already has a personal storage registration

Group setup can create a private space and save an address draft before the
broker checks its registration. If the DID already has a personal registration,
the broker stops. The draft does not reserve the address. Retrying signup will
reach the same check.

Before considering recovery, confirm the group DID, PDS origin and space key.
Check each source for that exact registration.

| Source | What to check |
| --- | --- |
| Inbox | Personal mailboxes, address claims, storage bindings and saved mail grants. Check projected mail separately. An empty projection does not establish that the private space is empty. |
| Space Host | The registration kind, pending authorization, saved sessions and grants awaiting revocation. A combined mail and groupware grant also counts. |
| Group host | Grants for apps acting as the group and the contents of its private mailbox space, including message history and referenced blobs. An authorization's display name alone does not identify its scopes. |

Stop if any personal mailbox, stored mail or outstanding storage grant exists,
or if a check is incomplete. Preserve the existing space and authorizations.
Record counts and the decision in the operator’s private tracker.

For a confirmed unused registration, any proposed change needs separate review.
It must apply only to the verified registration, exclude concurrent sign-ins,
callbacks and deliveries, and repeat the checks before writing. The broker’s
revoke endpoint revokes grants. It cannot convert a registration. After an
approved recovery, verify address creation, delivery to a current member and
loss of access after removal.

### Sign in to Mail and groupware together

Every Inbox login asks for Mail, Calendar, Contacts and Files at once. Inbox sends
`"apps": true` when it starts the login. When a member says no and then picks
"Use Mail only", Inbox leaves it out. That login asks for Mail only, and Calendar,
Contacts and Files ask when the member opens them.

This needs `services.comail-spaces-broker.inboxLogin = true` and the shared Inbox
client: `COMAIL_INBOX_SHARED_OAUTH=1` for all providers, or the PDS in
`inboxSharedOAuthProviders`. Pair `inboxSharedOAuthKeyFile` with
`COMAIL_INBOX_SHARED_OAUTH=1` only after `/oauth-client-metadata.json` is
routed and verified; the broker falls back to per-account OAuth clients if a
provider rejects the root client before consent. Without the shared client a login asks for Mail only.
The member sees one line for each app, from these published permission sets, and
one button:

| App | Permission set |
| --- | --- |
| Mail | `email.atmos.permissionMailbox` |
| Calendar | `email.atmos.permissionCalendar` |
| Contacts | `email.atmos.permissionContacts` |
| Files | `email.atmos.permissionFiles` |
| Settings, if Inbox asks for it | `email.atmos.permissionSettings` |

Publish all the sets before you turn the flag on. When a PDS refuses the request,
Space Host asks for less, in this order:

1. all the sets, then the same without settings
2. the exact permissions of all apps, without sets. The PDS shows these with its
   general warning about Spaces.
3. Mail only, as in a normal login

If a PDS breaks, or takes more than 6 seconds for one request or 9 seconds for
all of them, Space Host asks for the exact Mail permission at once. If the PDS then
gives less than Comail asked for one app, Space Host uses none of the app
permissions. In each of these cases sign-in works, and an app that has no
permission asks when the member opens it. A PDS that gives more than Comail asked
for is refused, as before.

If the member says no to all apps, Space Host returns `onboarding_error=declined`, and Inbox
offers a login for Mail only.

When a sign-in for all apps ends well, the redirect back to Inbox has the header
`Comail-Sign-In`: `all-apps`, or `mail-only` if the PDS gave less. The live check after
a release reads it.

The grant of all apps has the form that every Inbox login had before Mail got its
own permission. So members with an older login keep all their apps, and you can go
back to an older Space Host. Then a member whose PDS does not write its answer
with the member's DID, as the reference PDS does, must sign in again. With the flag
off, a new login asks for Mail only.

All apps use one encrypted OAuth grant and refresh lease. Each resource gets a
request view restricted to its own private Space and collections. A mail-only grant
never gains groupware permissions silently.

The full profile uses `private_key_jwt` server authentication so the provider can
remember the member's approval. Its P-256 key is created once in the existing
encrypted mailbox vault; only the public JWK is served in client metadata. Keep
the vault and its encryption key across restarts and deploys. A separate opaque
client URL avoids reusing cached public-client metadata. Existing mail sessions
retain their original public client identity and metadata for token refresh.

### The client address on the permission screen

A PDS shows only the host, `inbox.comail.at`, for a client at
`/oauth-client-metadata.json`. For every other client it shows the whole address.
So with `inboxSharedOAuthKeyFile`, Calendar, public events, Contacts, Files and
dropb.at start each new sign-in with that same shared client. This needs no
provider list and not `COMAIL_INBOX_SHARED_OAUTH`. Only the scopes of the one
request are on the screen, not the longer list in the metadata.

- **Callback:** `/oauth/<app>/callback/<id>` and
  `/oauth/calendar/owner/callback/<id>`, with one fixed ID for all members. The
  encrypted flow record names the member and the profile. The callback also needs
  that member's cookie, and each state works once.
- **Sessions:** each app keeps its own vault, session and DPoP key. The session ID
  says which client signed in. Refresh and revocation use that client, so older
  sessions keep the member's own client and nobody is asked again.
- **Fallback:** when a PDS refuses the shared client or its scopes, the app starts
  with the member's own client before any screen shows. A PDS can keep the metadata
  for some minutes, so this also happens just after a release that adds a scope or
  a callback.

The document also lists the callbacks and scopes of the flows that Inbox starts with
this client: sign-in, signup, waitlist, "Find me by handle", Marque DNS and group
mail. When one changes in `comail-inbox`, change `inboxFlowScopes` too. Until then
that flow works, and shows its long address.

The member's own clients exist because their metadata names the member's DID in
each scope. The shared client asks with `authority=self` instead. Keep their
metadata routes while sessions use them.

After a rollback, an older release cannot refresh the sessions of the shared
client. These members connect that app again. Their data stays on their PDS.

The profile requires per-account Calendar, Contacts and Files configuration.
Before enabling it, publish the `calendar`, `calendarPersonal`, `contacts` and
`filePersonal` Space declarations alongside `mailbox` under `email.atmos`, and
qualify their exact hosted provider. Missing declarations reject OAuth before login.
The option defaults off so the new reader can deploy before activation.
Configure Inbox's resource bridges separately; this consent option does not
activate their data routes.

The combined grant covers five owner-only Spaces. Sign-in opens or creates the
mailbox. The other apps can open their Spaces on first use. The targets are
`mailbox/<mailbox-key>`, `calendar/primary`, `calendarPersonal/personal`,
`contacts/personal` and `filePersonal/private`. Resource requests reuse that grant
after restart. Without the combined grant, each app has its own consent route.
Normal sign-in still authenticates the browser through OAuth; a stored grant
alone cannot sign someone in. Renewals retain the exact full permission set.
Revocation or changed required permissions require consent again.
A returning member still authenticates with their provider; approval reuse
depends on that provider's consent and browser-session policy.

Disable `inboxLogin` and complete a fresh mail-only sign-in before restoring a
reader without this authenticated profile. Keep encrypted vaults and PDS records;
a code revert does not revoke a provider grant or remove stored resources.

### Private staging mailbox

For the isolated staging check, configure one or two synthetic PLC DIDs and
their exact fixture handles in the broker's `accounts` list. Use the primary
mailbox key and distinct opaque provisioning and steady paths for each owner.
Enable mailbox authority with its own staging bearer. Keep empty-account mode,
shared Inbox groupware, submission roles, and certification relay off. The
broker uses the staging vault and accepts only explicitly configured accounts.
It saves the configured admissions during startup, before it opens the listener.
After it saves a second admission, rollback needs both entries, the existing
vault and key, and a release that supports both entries.

Set `services.comail-spaces-broker.privateFixture` with the exact PDS, PLC and
metadata origins, `socketPath`, and `caFile`, or set both
`COMAIL_SPACES_FIXTURE_DOMAIN` and `COMAIL_SPACES_FIXTURE_BROKER_ORIGIN` in
operator configuration (fixture mode restricts the broker to at most two
explicitly configured synthetic mailboxes). The staging module uses
`https://alpha.fixture.example`,
`https://plc.fixture.example`, and
`https://meta.app.fixture.example`. Set the broker's
`plcOrigin` to the same fixture PLC. Give the service access to the private
TLS forwarding socket and public fixture CA. The process uses the CA only
for that transport and checks the original HTTPS hostname.

Publish each owner's two broker-generated metadata documents at their exact
paths on the fixture's metadata app. Keep the broker's HTTPS browser origin on
the staging site. Route `/onboarding/`, the two OAuth callback paths and the
fixed `/webmail/login` return through the test reverse proxy. Keep the authority
endpoints private and give the test Inbox the matching bearer token.
Use the fixture browser to verify a first mailbox signup and returning
login, and verify a separate fixture DID cannot start or redeem the owner's
sign-in or read its mailbox.

### Browser sign-in and callback

Inbox resolves the handle and PDS on the server for routing, then calls
`POST /v1/onboarding/start` with `version: 2` and a browser challenge under its relay bearer.
The broker always starts interactive OAuth, even if this mailbox already has a
grant. After checking the OAuth subject and issuer, it creates or verifies the
private Space, proves scoped access, persists the grant, and initializes the
mailbox. It redirects to the fixed `/webmail/login` return without a token in the
URL. Inbox returns to the same endpoint with `version: 2` and the nonce from its
short-lived signed browser cookie. Confirmation is bound to the exact DID/PDS
and callback session, checked against fresh mailbox access, and consumed once.
A stored grant or an unfinished callback cannot authenticate a browser.
Version 2 requires exactly one of `loginChallenge` and `loginNonce`; version 1
retains the earlier authenticated onboarding contract and rejects both fields.
Temporary initialization failures can retry on the same browser return before
completion reports readiness.

Inbox opts into browser error redirects with `X-Comail-Onboarding-Errors: inbox`.
Older clients keep local error responses, so either service can deploy first.
Browser sign-in failures return to Inbox with a fixed error reason. Inbox owns
all recovery screens; OAuth values and provider error text never enter the URL.
Before consent, a read-only request checks the exact PDS for missing Spaces.
Outages and permission denials remain separate from missing Spaces.

Deploy this broker contract before the companion Inbox single-consent path.
The earlier onboarding endpoint and operator provisioning flow remain available
for compatible clients. Resource bridges and provider qualification remain
separate deployment requirements.

### Copy private data before moving a PDS account

A public repo export leaves out private Spaces. Use the [transfer tool](../internal/spacesdk/transfer.mjs)
on the owner's trusted machine after creating the same PLC DID on the new PDS
and **before** changing the DID document. If the source is already offline,
ask the previous provider about recovery. Never import over new data.

Use two Spaces providers that support STAR export and import. The new account
must be inactive. Start with no target Spaces and keep exclusive access.
Pause delivery and edits through the switch. Import replaces whole repositories
and has no conditional write. Changes after the last check can be left behind.

Run `npm --prefix internal/spacesdk ci` with Node 24.22 or later. Have the
account migration client pipe one JSON object to
`node internal/spacesdk/transfer.mjs --auto`. A Node client can instead call
`await migratePersonalSpaces({ did, source, destination })` from the same module.
Each endpoint needs its exact HTTPS `origin` and a separate short-lived
`accessJwt` from the owner's full account session. Verify both origins first.
Keep tokens out of arguments, files, logs and Comail services.

The tool checks all targets before writing. It copies the primary mailbox and
any existing personal calendar, calendar settings, contacts and private files.
It leaves out [webmail settings](member-settings.md), which webmail saves again
on the new PDS.
It refuses shared targets or extra writers. It checks policies and records,
including file chunks, folders, flags and send history. It reads back every message
and every file stored as one blob. Limits per Space are 1 MiB of metadata and
100 MiB of records. A message can be 10 MiB and a file 35 MiB.

- **Success** returns the Space list and counts of messages and blobs.
  Only then should the calling client finish the provider's move. Reconnect
  below. Keep a recovery copy until you have checked the result.
- **Temporary failures** trigger up to three retries with backoff. Each attempt
  checks both accounts again. A matching partial copy resumes at the missing
  records, messages or files. A completed copy passes without another write. After
  a client crash, rerun the same command with valid sessions.
- **Failure** exits nonzero or rejects the call. Stop the switch and keep
  the source active. Renew expired sessions. Investigate changed data, access
  policies or conflicting destinations before retrying. The tool never deletes
  data, changes the DID or activates an account. Reverting it leaves copied
  records in place.

For a read-only preview of a fresh move, use `--check --all`. For a single
copy that refuses existing targets, use `--copy --all`. Omit `--all` from
either command for mail only.

### Reconnect personal Spaces after a PDS move

With Inbox login enabled, sign in and confirm the new server. Approve access
to Mail, Calendar, Contacts and Files. If you previously reconnected only
Mail, sign in again for the other apps. Reconnecting opens data already on
the new PDS. An app can start empty if its data stayed on the old server.

Inbox sends `moveMailbox: true` only on the interactive version 2 login start.
Normal login still rejects a different server. Group accounts, pinned providers
and accounts with an operator replacement plan cannot use this path.

Space Host checks the DID document before starting, at callback and before
switching. The new grant must open or create the primary mailbox. The broker
saves the route in the encrypted vault when it consumes the browser confirmation.
If sign-in stops, start it again.

Verify an old message, receive and reply, open a contact and event, and download
a file. Check again after restart. Keep the vault and key. Rolling back to a
mail-only broker can send the other apps back to the old PDS and require
fresh mail consent. Restore a compatible release before resuming access.

### Start with an empty mailbox after a PDS move

Use an empty replacement only after the member confirms they want to start over.
The Inbox and Space Host deployments must support mailbox replacements. Prepare
the new Inbox binding at the existing address using the Inbox operator endpoint
while the old binding is revoked and Inbox access is paused.

Set `services.comail-spaces-broker.mailboxReplacementFile` through the normal host
deployment. Point it to an owner-only JSON file that contains an array of entries
with `id`, `did`, `spaceKey`, `oldOrigin` and `newOrigin`. Generate a new 16-byte
random `id` as lowercase hex for each replacement. Match the saved DID, Space key
and old HTTPS origin exactly. The broker supports live-check admissions for this
operation. Keep the private plan out of Git and the Nix store.

Resume Inbox access when both services are ready. Ask the member to sign in and
authorize mail on their current server. Space Host verifies the DID document
before OAuth and before accepting its callback. The old admission and grant
continue to select Calendar, Contacts and Files. The replacement uses a separate
OAuth client and mail grant. It creates the mailbox Space if missing and keeps
records already present on the destination.

Check broker health and confirm that a separate test account can still sign in
and use mail after deployment. If Space Host rejects the plan, it logs a warning
and starts with the saved routes. Treat that warning as a failed replacement and
pause the affected mailbox until the plan is corrected. Verify that the member
can open the replacement at their existing address before closing the incident.
Keep the plan installed across broker restarts. To roll back, pause Inbox access, remove
the plan through the host deployment, and coordinate the Inbox binding before
resuming access. Removing the plan restores the broker's old target while
retaining both saved grants and the data at both providers.

### Reconnect Calendar after an empty mailbox replacement

Keep the existing Calendar route if the member needs to recover events from the
previous PDS. When the member agrees to start over, add `"replaceCalendar": true`
to their approved mailbox replacement entry. Keep its existing ID and addresses.
Deploy the updated private plan through host CI after deploying a broker that
supports this setting.

The member opens Calendar, follows its authorization prompt and approves access on
the current PDS. The broker checks the DID document and requests a Calendar grant
with a separate client. It opens the existing Calendar Space on the new PDS or
creates it if missing. Check that the member can load Calendar and that mail still
opens. The old Calendar Space and grant stay in place. Contacts and Files keep
their existing routes.

To undo the Calendar switch, remove `replaceCalendar` and redeploy the plan. Do
this before rolling back to a broker release that does not recognize the field.
Removing the flag does not delete events or revoke grants at either provider.

### Pin a provider certificate

Set `authorityCertificateSha256` and supply the matching owner-only evidence
file. The module passes the credentials through systemd `LoadCredential`.
At startup the broker checks the report’s digest and requires passing results
for the exact hosted transport, epoch, origin, schema set and recovery checks.
Live-check admission reports no certificate digest. It verifies mailbox access
at login. A hosted conformance run supplies different evidence.

### Snapshot errors and recovery

When Space Host needs renewed owner consent, `/authority/v3/snapshot` returns
HTTP 409 with `{"error":"ReauthorizationRequired"}`. Ask the owner to reconnect
before retrying. Older clients handle it as a failed read.

| HTTP status | Error | When it occurs |
| --- | --- | --- |
| 400 | `InvalidTarget` | The body, protocol version or target is invalid. |
| 500 | `SnapshotFailed` | The broker could not set the response write deadline. |
| 502 | `SnapshotFailed` | The read failed or the result did not pass validation. |
| 502 | `SnapshotTooLarge` | The broker could not encode the snapshot within the response limit. |

The response gives clients a safe error code. Snapshot, inventory, and message
reads allow up to 2 minutes for provider verification plus 15 seconds for
response transfer (raising the 45-second default write timeout when
`proofTimeoutSeconds + 15s` exceeds it). Request duration buckets cover the
two-minute snapshot budget, response transfer and ordinary short requests.

A completed identity lookup that finds a different, valid PDS origin preserves
the existing moved-PDS response during writes, including credential renewal and
readback. Two paths do not yet: a retry of an already stored message, whose
receipt check reports any read error as an integrity failure, and calendar
credential renewal. Clients sending `X-Comail-PDS-Moved: 1` receive HTTP 409 `PDSMoved`;
older clients keep the route's HTTP 502 error, such as `StoreFailed` or
`CopyFailed`. Failed or incomplete lookups do not establish a move. A joined
rate limit takes precedence and keeps HTTP 429 and `Retry-After`.

For incoming stores, send `X-Comail-Store-Reauthorization: 1` to receive
HTTP 409 `ReauthorizationRequired` when a mailbox refuses access before the
message write. Older clients and failures during commit or readback keep
HTTP 502 `StoreFailed`. Neither response acknowledges mail. If the PDS
refuses delegation with 401 `AccountTakedown`, the broker waits one minute
before asking again on that session. A new session can try immediately.

`PDSMoved` on a write does not say whether the write happened. A store whose
batch committed successfully can return `PDSMoved` if its verification read
finds the move. Like other failures of the read after commit, it returns an
error without a verified receipt. Callers must keep their receipt checks and
safe retry rules; this response does not prove that nothing was written.

Folder and message-state writes check the full authenticated causal metadata
before and after each mutation. They reuse unchanged bodies without downloading
them. Full snapshots and recovery verify the original message bytes.

### Read mailbox inventory

Send `X-Comail-Native-Inventory: 1` to negotiate `nativeInventory`.
`POST /authority/v3/inventory` accepts `limit` (1–500) and optional
`snapshotId` and `after`. For the next page, send the returned snapshot ID and
use `nextAfter` for `after`. The broker can reuse a matching verified snapshot
when the request supplies a matching `snapshotId` and non-empty `after` within
30 seconds. If a fresh read no longer matches the
snapshot ID, or the cursor is missing from that snapshot, the broker returns
HTTP 409 `Conflict`. Start again from the first page.

Pages contain current message states, including deletions, selected-version
metadata and folders. The first page checks the current signed commit before
the broker can [reuse the verified inventory](architecture.md#snapshot-verification-and-recovery).
Ordinary inventory reads fetch metadata only. To negotiate email summaries,
add `X-Comail-Inventory-Summary: 1` alongside `X-Comail-Native-Inventory: 1`. If the broker
advertises `nativeInventorySummaryVersion: 1`, set `emailSummaryVersion: 1` in
the JSON request body to include summaries for live entries. The broker fetches and verifies the
message blobs needed for summaries that it cannot reuse. A message whose content
the PDS no longer has keeps its row: the summary has no sender or subject and its
`preview` says that the content is missing.

To fill the first screen of a large mailbox, set `newestInbox: true` with a
`limit` of 100 or less and no `snapshotId`, `after` or `logicalMessageId`. The
broker returns only the newest messages in the inbox folder, with no `nextAfter`.
They are in message ID order, as on ordinary pages, so sort them by `deliveredAt`.
`total` counts the messages in the inbox folder. Read the ordinary pages next: this
answer cannot show what other folders hold or what was deleted.

Use `/authority/v3/messages/read` to check the state and bytes of one selected
message. Full recovery checks every referenced blob.

To negotiate `nativeInventoryLookup`, add `X-Comail-Inventory-Lookup: 1`
alongside `X-Comail-Native-Inventory: 1`. When the broker advertises lookup,
pass `logicalMessageId` and `limit: 1` with no `after` cursor. The broker checks
the current signed commit and returns zero or one entry. If you supply a
`snapshotId`, a different current snapshot returns HTTP 409 `Conflict`.

Send `X-Comail-Mail-Delivery-Time: 1` for `deliveredAt` in inventory entries
and selected reads. This value comes from the stored PDS delivery time. The sender’s Date header
is separate. Older records can omit the delivery time. Requests without the header keep the response shape older Inbox
builds expect.

### List and read deleted mail

Comail never removes mail from the PDS. Its mailbox grant lets it read and create
records, and a deletion is a new state record that says the message is gone. So
Inbox can offer a member their deleted mail without a copy of it anywhere else.

Add `X-Comail-Deleted-Mail: 1` to the capabilities request, next to the inventory
and message read headers, to negotiate `nativeDeletedMail`. Then:

- Send `/authority/v3/inventory` the field `deleted: {"days": 30, "position": 0}`
  with `emailSummaryVersion: 1` and a `limit` of 100 or less. The answer has
  `entries` with `deletedAt`, the last deleted first, and the `total`. It goes back
  at most 30 days.
- Send `/authority/v3/messages/read` the field `deleted: true` to get the verified
  bytes of one of them. `folders` holds only its folders that still exist.

The list leaves out drafts, because each sent draft is deleted. It also leaves out
a message when the member still has mail with the same bytes: that one was moved by
a mail client, or restored. Each row can need one message read, which the summary
cache keeps.

Both only read. Space Host never brings a deleted message back. To restore one,
store its bytes as a new message.

### Find an outgoing send

The Inbox submission bearer can call `POST /authority/v3/submissions/inventory`
with the usual version and target, an `operationId`, and `limit: 1`. Omit the
cursor and snapshot ID. A successful response contains the current send or an
empty entries array. The total is zero or one.

For a personal mailbox with a fixed reader, Space Host indexes the journal
after verifying its contents. Each lookup checks the current grant and the
signed repository head. A cold index or a changed head needs a fresh inventory.
The index is held in memory and works with existing journal records. Older
hosts return `400 InvalidRequest` for the new field and still support paging.

### Folder changes and writer ownership

The official authority accepts custom-folder creates, renames and tombstones at
`/authority/v3/folders/append`. Edits retain the folder ID and require exact
snapshot and head checks. A folder can be tombstoned only after its live messages
have moved or been deleted. The mailbox engine serializes its writes within one
process; folder deletion requires the existing single-writer mailbox deployment.
The multiplexer rejects two engines for the same Space and member repository in
one process. It does not exclude another process or a direct PDS writer. Keep
activation blocked until deployment enforces a single writer for each mailbox.
Recovery retains a matching live folder's PDS ID when Stalwart assigns a new ID.

## IMAP identities in PDS

The IMAP identity allocator stores protocol numbers and message references in
`email.atmos.imapIdentity`. It stores no message bodies. Each folder has a
UIDVALIDITY value, and each message's folder membership has a UID. Flags keep
the UID; removal followed by re-addition gets a new UID. A fresh adapter reads
these assignments from the authenticated PDS source.

Assignments use consecutive, create-only record keys. An occupied key rejects
the whole batch, so concurrent adapters retry from the committed history.
Missing message assignments use batches of at most 200 records, the stock PDS
limit. A lost reply is resolved by reading PDS. An unchanged mailbox needs one
complete source read and no writes. This does not fetch message bodies.

The allocator rejects invalid or incomplete identity history, exhausted numbers,
and snapshots or planned writes above 100,000 repository records. This count
check is not an atomic quota against unrelated concurrent writes: the stock
Spaces write API has no repository compare-and-swap parameter.

The authenticated `/authority/v3/imap/mailbox` route returns at most 100 current assignments
per page, with UIDVALIDITY, UIDNEXT and a source snapshot ID. Later pages must
name that same snapshot. The `X-Comail-Native-IMAP: 1` capability request opts in
to its response field; older clients receive the preceding capability shape.
Each page uses the complete verified source inventory. Measure this cost with a
20,000-message mailbox before activation.

### Subscriptions and reader compatibility

The same identity history stores IMAP subscriptions as name-only append-only
records. `POST /authority/v3/imap/subscriptions/read` returns active mailbox names in
sorted order. `POST /authority/v3/imap/subscriptions/set` takes `operationId`,
`mailboxName`, and an explicit `subscribed` boolean. The receipt identifies the original committed operation. Retrying that operation returns the same receipt;
it does not reapply an older value after a later subscribe or unsubscribe. Only
`INBOX` ignores ASCII letter case. Other names remain exact and survive folder
rename or deletion. Both routes require the opt-in IMAP capability and exact
expanded IMAP grant. These records share global PDS slots but do not consume
message UIDs or store message content. The application validator is now v10;
the existing folder and message record encodings remain unchanged.

New subscription writes and folder-name generations after the first creation
are disabled. This release has no qualified provider enforcement for independent
reader compatibility or serialization of reader registration with these writes. Host
refuses both record forms before borrowing a writer, including mixed batches;
the API returns `409 ReaderCompatibilityRequired`. A fresh OAuth grant does not
remove this limit. Valid stored records remain readable, and exact read-only
operation replay remains available. Enabling new writes requires reviewed and
qualified provider enforcement; there is no managed-reader requirement or override.

### APPEND and message reads

`/authority/v3/messages/store` accepts optional `deletePending: true` for an IMAP APPEND;
it writes that flag in the initial message state. Omission means false.
`/authority/v3/imap/messages/read` fetches and verifies one exact PDS message version.
IMAP can still read a message marked `\Deleted` until EXPUNGE removes it.
Tombstoned messages remain unavailable.

IMAP APPEND can pass `deliveredAt` to `/authority/v3/messages/store` to retain
its original internal date. The operation claim binds that date to the
request. A retry with another date conflicts. IMAP verified reads return the
stored date. Requests that omit the date keep their current operation identity.

`/authority/v3/imap/copy` copies up to 49 messages in one create-only PDS batch. The
request binds an operation ID and source snapshot to the source folder's
UIDVALIDITY and each message's UID, logical ID and version. It returns the new
logical IDs and destination UIDs. The copies retain the verified bytes, date
and flags. An identical retry returns the original result even after the
snapshot changes; changed inputs conflict. Each copied message currently needs
another complete source read. Measure batch latency before activation.
If the batch reports `RecordAlreadyExists` and read-back also fails (including
with a moved PDS), HTTP 409 `Conflict` takes precedence, as on main. A
read-back that needs renewed consent returns `ReauthorizationRequired` instead.

### Consent and rollback for IMAP identities

New consent includes the identity collection. Older grants for five or eight
collections keep their existing mail access. Missing identity writes return
`ReauthorizationRequired`; they do not use another mailbox store. Combined Inbox
consent must pass its full resource checks before granting mail
operations. Calendar views cannot borrow mailbox writes.

External IMAP access is not enabled. Activation still needs mailbox schema
publication, reviewed Inbox protocol wiring, and a connected-client recovery
test. Application validation is version 10; existing qualification evidence must
be renewed before activation. Keep identity records during recovery. After
assignments are written, rollback must
retain a broker that understands this collection; older brokers reject it.

## Calendar and groupware configuration

The groupware plan extends this repository's
official Spaces broker and protocol components with a separate calendar profile.
The [`internal/calendarstate`](../internal/calendarstate) tests check synthetic
event state. Provider authorization and credential behavior after member removal
require separate qualification. These tests do not certify a deployed broker.
The [actor-private calendar profile](calendar-personal-spaces.md) defines a
separate exact Space audience and grant for personal properties. Its transport
does not yet enable private event updates or hosted activation.
The [calendar invitation API](calendar-invitations.md) connects owner-service
issuance, member consent, and membership admission for one configured offer.
The broker can mount its routes through an explicit `calendar` configuration,
using a separate encrypted vault and previously authorized owner sessions.
Calendar initialization failures leave mail and health routes available.
The module defaults to calendar disabled. The disposable provider
proof exercises native PDS authorization and Bulwark's existing UI; hosted
activation and standards-facing projection still need qualification.

The NixOS module's `services.comail-spaces-broker.calendar` options serialize the
existing broker calendar configuration only when `calendar.enable` is set.
With `calendar.perAccount = true`, the broker uses its existing verified Spaces
account directory. Inbox checks the live Groupware decision and Spaces setup on
every request. Each account owns its calendar on its own PDS. The configured epoch selects
`email.atmos.calendar/primary` or the older `email.atmos.calendarPrototype/primary`.
The per-account mode needs no fixed owner, invitee or second audience. The existing PDS
authorization flow grants read/create and creation of this exact private calendar,
without changing members or authorizing mailbox collections. Multiple events,
updates, recurrence, cancellation and rebuild use independent canonical histories.
Sharing and the separate personal/source profiles remain on the fixed-offer
prototype. Explicit owner/member configuration retains that prototype for
compatibility. Runtime credential sources are loaded with
systemd `LoadCredential`; calendar OAuth state and its key use separate files
under `/var/lib/comail-spaces-broker`. Credential sources must be distinct and
outside the Nix store. Review existing grants and public OAuth routing before
activation, then apply host configuration through the infrastructure GitOps
workflow. Reverting configuration disables the routes but does not revoke grants
or delete the persistent calendar vault.

`calendar.timestampedWrites` defaults to false. Deploy all timestamp-aware
readers before enabling it in reviewed host configuration. With it off, new
calendars and legacy edits retain their original record format and unknown
dates. Once timestamped records exist, turning the setting off preserves reads
and accepted retries but rejects new event mutations on those histories. Keep
timestamp-aware readers for rollback; disabling writers cannot undo records.

Contacts and files support `perAccount` configuration through the same admitted
Spaces directory. Inbox derives each actor’s exact personal resource binding;
Host selects that actor’s PDS and keeps separate OAuth grants and vaults.
The existing Contacts and Files screens use those APIs when activated.
[Contacts](personal-contacts-spaces.md) and [private files](private-files.md)
document consent, write receipts, recovery, folder semantics and deployment gates.
These are native PDS resources; no mailbox data transfer is required.

## Recover an older HappyView installation

Before retiring HappyView on an older installation, run the Inbox startup
inventory on the host that owns the bindings. It checks pending and revoked
bindings as well as active ones. Inbox refuses to start if any binding still
selects HappyView. GitHub configuration cannot establish what is in that
database.

Keep the HappyView database and encrypted secret history. To restore the old
service, roll back to the preceding broker archive through the release workflow
and revert both the infrastructure retirement and the Inbox startup guard.
