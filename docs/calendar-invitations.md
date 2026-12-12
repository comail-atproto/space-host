# Calendar invitation API

`calendaradmission.NewHandler` composes one owner-prepared offer, its member
consent API, and membership admission on one broker origin. The constructor
checks the exact calendar target and the opaque OAuth metadata/callback profile.
It performs no network or storage writes. The broker command mounts these routes
only when its optional `calendar` configuration explicitly enables one offer.
Calendar remains experimental and default-off. Owner login and Inbox integration
remain prerequisites under the groupware plan.

The owner service supplies a calendar-only encrypted vault, the member's calendar
OAuth manager, an authenticated owner calendar client, and a separate owner
membership client. Its server bearer must be distinct from mail credentials and
must never reach the browser. Before forwarding an owner operation, the caller
must authenticate the owner and authorize the exact configured calendar. Holding
an invitation link or completing member OAuth does not authorize owner operations.

## Routes

| Request | Authorization | Result |
| --- | --- | --- |
| `GET /oauth/calendar/owner/client/<profile>/metadata.json` | Public configured owner data or membership profile | Serves fixed metadata without opening the vault. |
| `POST /calendar/owner/invitation` | Owner service bearer | Returns `invitationUrl` after checking current authenticated owner policy. |
| `GET /calendar/invitations/<token>` | Previously issued link | Describes the exact offer and sets the private browser nonce cookie. |
| `POST /calendar/invitations/<token>` | Same-origin request, nonce cookie and JSON challenge | Starts member OAuth and returns `authorizationUrl` for browser navigation. |
| `GET /oauth/calendar/client/<profile>/metadata.json` | Public opaque OAuth profile | Serves the exact calendar client metadata after issuance. |
| `GET /oauth/calendar/callback/<profile>` | Exact callback, state and browser nonce | Persists consent and acknowledges it. |
| `POST /calendar/owner/admission` | Owner service bearer | Rechecks persisted consent and live member authorization, then confirms provider access and canonical membership. |

Both owner requests take an empty JSON object, `{}`, with
`Content-Type: application/json` and `Authorization: Bearer <server bearer>`.
They reject browser-origin requests, target selectors, query parameters, duplicate
authorization headers, and encoded paths. The constructor fixes the Space,
invitee DID/PDS, role, offered policy and expiry. Responses use `no-store` and
`no-referrer`; errors omit private identities and credentials.

Issuance appends no calendar records and grants no provider access. The invitee
must confirm the offered membership, navigate to their PDS, and authorize its
exact calendar grant. The callback's acknowledgement means consent was recorded.
Only the separate owner admission response, `{"status":"admitted","policyId":...}`,
confirms that access and the canonical owner policy were read back successfully.
The owner backend needs a same-origin browser completion flow to invoke that
operation; this API does not supply its UI, polling, notifications, or scheduling.

## Broker configuration

Omit `calendar` to leave the routes disabled. When present, the object requires
`enabled: true` and every field below. It describes one immutable offer; requests
cannot choose another owner, invitee, Space, policy or role.

| Fields | Contract |
| --- | --- |
| `epoch` | Exactly `spaces-alpha-20261001-calendar-prototype-v1`. |
| `ownerDid`, `ownerPdsOrigin` | Exact owner DID and public HTTPS PDS origin. |
| `memberDid`, `memberPdsOrigin` | Different invitee DID and its exact public HTTPS PDS origin. |
| `spaceKey` | Exact key of the owner's `email.atmos.calendarPrototype` Space. |
| `role`, `policyId`, `expiresAt` | `editor` or `viewer`, offered current policy record key, and RFC 3339 expiry at most seven days ahead. Expired offers can restore historical control state but cannot admit members. |
| `ownerProfileId`, `membershipProfileId`, `memberProfileId` | Three distinct random 32-byte identifiers, encoded as unpadded base64url. |
| `ownerTokenFile` | Owner-only file containing a separate printable server bearer of 32 to 512 bytes, distinct from mail and certification bearers. |
| `vaultFile`, `vaultKeyFile` | Existing calendar-only encrypted vault and its owner-only key. |
| `ownerSessionIdFile`, `membershipSessionIdFile` | Distinct owner-only files referencing previously authorized owner data and membership sessions in that vault. |

All five credential/vault paths must be distinct absolute paths, separate from
mail and certification credentials and evidence. Secure-file checks reject unsafe
file permissions and final symlinks. Session references are canonical
unpadded base64url values of 16 to 64 decoded bytes, with one optional trailing
newline. They are opaque SDK session identifiers, not access tokens.

The owner data session needs the exact calendar read/create grant. The separate
membership session needs the exact calendar `read_self` and `manage` grant. Both
must belong to the configured owner DID/PDS and be obtained through the matching
configured OAuth profile. The pinned SDK does not persist the original client ID
in its session data, so the runtime checks identity, origin and scopes but cannot
independently prove that provisioning used the declared client ID.

Owner profile metadata is available without secrets or sessions. Its declared
redirects are `/oauth/calendar/owner/callback/<profile>`. This batch does not
implement those callbacks or owner-login UI; metadata alone cannot complete an
owner authorization flow. A reviewed owner-login integration must provision both
sessions before private calendar operations can succeed. The runtime opens an
existing vault and never creates a replacement for missing owner authorization.

Private calendar initialization happens on a request. Missing or invalid calendar
credentials return a redacted `503` while mail and `/healthz` remain available.
Initialization can retry on a later explicit request, including rereading a
corrected bearer file. After successful initialization the bearer and sessions
are bound for that process; rotation requires the reviewed deployment path.
Malformed structural configuration still fails broker configuration validation.
Each operation checks the current owner grant and obtains a fresh owner session
lease. Space read credentials are reused for the same grant until shortly before
they expire. Provider membership calls use their separate management session.
Shutdown closes the calendar vault. There is no polling or background provisioning. The
Inbox-backed owner removal path retires the removed member’s accepted and
browser-profile OAuth sessions after provider ACL and canonical removal are
verified. The legacy invitation routes do not trigger that cleanup.

## Retries and lifecycle

### Issuing the link

One exact offer and OAuth profile receives one random invitation link. The
encrypted vault persists the link before its pending consent record. Concurrent
requests and interrupted writes reuse that link; an authenticated issuance retry
can finish a missing pending record. Public requests never create offers or repair
an incomplete issue. Reconstructing the handler with the same configuration
restores its existing link from the vault without starting OAuth.

### Checking owner policy

Every issuance checks the current authenticated owner policy. Space Host rejects a stale policy,
existing membership or expired offer. Admission uses the existing
installer's deterministic canonical policy as its checkpoint. A retry checks live
member authorization again and cannot restore a removed provider entry or
reinstate membership after a later owner-policy change.

### Ordering writes

All owner policy and provider membership writers need serialization in the owning
service. The handler serializes its own owner requests; multiple handler instances
and other writers do not share that mutex. The pinned provider offers no atomic
compare-and-swap across these operations. A provider grant may succeed before a
canonical write fails. Inspect the provider grant and canonical policy before retrying. Space Host
leaves recovery to the operator.

### Expiry and token cleanup

Offers last at most seven days and browser authorization flows at most fifteen
minutes. Expiry blocks new issuance and admission. Link and consent records retain
their encrypted OAuth cleanup handles until the handler confirms token retirement.
OAuth sessions need separate cleanup. The vault bounds its total
records and file size and fails closed at capacity. Accepted membership uses a
durable OAuth handle independently of invitation expiry.

### Removing a member

Before deleting an encrypted session, the handler confirms the provider revoked
both its access and refresh tokens. This includes grants retained during renewal. A failed retirement leaves
membership denied and returns an unavailable result. Repeating removal with its
original policy checkpoint retries cleanup after restart without restoring access.
A renewal callback rejected after removal attempts the same retirement; its
profile reference remains available for a later owner cleanup retry.

Consent and profile references remain encrypted recovery checkpoints. Cleanup of
expired or abandoned offers and purging these metadata records remain separate
work. Do not expire handles while unretired tokens can still exist.

In the native fixture, existing Space credentials could still read for about
ten minutes after provider membership removal. Keep that observation visible
when Inbox explains access removal.

## Evidence and remaining work

Go tests cover owner-route authorization, target rejection, admission retries,
removed-ACL protection, concurrent issuance, encrypted restart recovery, and
interruption at each issuance persistence boundary. HTTP orchestration uses
scripted owner/provider runtimes. Separate consent tests exercise the real OAuth
SDK against synthetic token servers with seeded initial authorization requests.
Provider ACLs and canonical policy changes require separate reference-PDS
qualification with disposable accounts.

Broker tests cover explicit configuration, credential separation, static owner
metadata, encrypted-vault composition with real OAuth managers, changed-session
rejection without revocation, request-driven recovery, and mail/health availability
when calendar initialization fails. These use synthetic HTTP requests and grants.

The separately maintained browser proof exercises real PAR, PDS consent, callback cookies,
Inbox-backed owner admission, renewal, restart, removal and retirement against two
reference PDS hosts. It injects a revocation failure, checks denied membership,
then retries the original removal and confirms retirement of distinct access and
refresh tokens for both accepted and renewed grants. A held renewal callback
released after removal is denied and its tokens are retired too. The return page
is a fixture response; complete Bulwark-to-provider UI verification, standards
projection recovery, abandoned-grant cleanup and reviewed hosted activation remain
acceptance work. Calendar remains opt-in.
