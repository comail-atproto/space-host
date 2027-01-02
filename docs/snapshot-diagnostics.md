# Mailbox snapshot failures

## When a read retries

A successful v3 snapshot verifies the repository, reduces its metadata, fetches
and verifies every referenced message blob, and checks that the source remained
stable. A changing source discards the entire attempt. The engine tries at most
three complete reads, waiting 100 ms and 200 ms between attempts. Upstream
502/503/504 responses and transport timeouts before a GET response can also
trigger a fresh read. The caller's cancellation and deadline bound the attempts.
Writes are never replayed by this retry policy.

Authorization, revocation, wrong targets, malformed commits, altered bytes,
resource limits and unknown failures stop immediately. HTTP 429 is not retried;
a provider's rate-limit response needs its own recovery policy. Verification
checks remain mandatory on every attempt. Unknown read and credential-acquisition
failures use `read_failed`; they are not evidence of malformed commits or altered
message bytes. An authorized read that fails at the provider or returns invalid data uses HTTP 502
`SnapshotFailed`. A snapshot above the response limit returns HTTP 502
`SnapshotTooLarge`. Renewed owner consent returns HTTP 409
`ReauthorizationRequired`. See [snapshot errors](mailbox-operations.md#snapshot-errors-and-recovery).

## Diagnose a request

Each authenticated, target-valid snapshot request adds an `X-Request-ID` response
header and emits a `mailbox snapshot` event through the service's existing logs.
The ID is the one that the caller sent, or a new one. Every surface also writes one
`comail.failure:` line for each answer that failed, with the same ID; see
[failure log](failure-log.md).
Events contain the request ID, an opaque `binding_id`, outcome, failure stage,
upstream HTTP status when available, elapsed milliseconds, read attempt count,
and the last transient failure's classification. Recovered requests retain the
retry cause in `retry_category`, `retry_stage` and `retry_upstream_status`.

### Read the last-success metric

`last_success_age_ms` measures the age of the last validated, encoded snapshot
for that binding. `-1` means no success has been recorded in this process.
It measures provider read health, not completion of Inbox's reconciliation or
HTTP response delivery. Group failures by binding; other configured accounts
may have independent authorization or setup failures. Binding IDs change when
the handler is recreated, including a process restart.

### Use the logs to locate a failure

Filter `status=502`, inspect `category` and `stage`,
and watch rising `last_success_age_ms` across repeated failures for an active
binding. Successful requests with `attempts>1` reveal recovered transients.
These events contain no mailbox identity, source identifiers, mail, credentials,
provider URLs, response bodies or raw errors. Preserve enough service and PDS
log history to correlate an incident by time. PDS request logs remain private.

The historical intermittent 502s have no established root cause. Classified
production events are required before attributing them to concurrent writes,
upstream availability or another failure.

## Other authority failures

Every authority server-error response also emits an `authority request failed`
warning with its fixed API `code`, HTTP `status`, bounded `category`,
`upstream_status` and, for handlers that pass a cause, the same opaque
`binding_id` as the `mailbox snapshot` event. Codes such as `InventoryFailed`, `ReadFailed` and
`ProviderUnavailable` identify the failed handler without logging a request
path or mailbox identity. Native inventory, selected-message reads and
capabilities pass their underlying error through the same classification used
for snapshots. Unknown causes retain category `unknown`; do not infer corruption
from them. An upstream status of zero means none was
classified.

Successful responses, rejected authentication, owner-consent conflicts and
other client errors do not emit this warning. When the caller disconnects
first, these handlers answer HTTP 499 and log an `authority request canceled by
caller` info event instead.

Existing detailed snapshot events remain available. These
warnings contain no request paths, queries, headers, targets, message contents,
credentials, provider bodies or raw errors. After a reviewed release, correlate
the code and classification with the incident time, repair the failing operation
through normal CI/CD, then verify that same operation. A new diagnostic or a
quiet alert alone does not establish recovery.

A member PDS that answers the delegation request with HTTP 403 and the XRPC
error `ScopeMissingError` (`ScopeMissing` on a group host) no longer grants the
mailbox Space. Every read,
including submission requests, then returns HTTP 409 `ReauthorizationRequired`;
retrying cannot help until the member signs in again. Any other 403 keeps the
ordinary server-error answer. Each delegation 403 also logs a `member PDS
refused delegation` warning with `signal` set to `scope_missing` or
`unrecognized` and no upstream text.

Category `target` means the broker refused to act for a repository that does
not match the stored binding. Some checks name themselves in `reason`:
`repo_pds_origin` means the member's DID document now names a different PDS
than the binding, and the broker stops before any credential or PDS request.
Signing in again does not change the binding's PDS. An operator must confirm
the move and update the account's PDS origin. `response_url` means an
authenticated response came back for a different URL than the request. An
empty reason means another target check failed.

Two read-only broker modes help an operator check a moved account. Both take a
private JSON plan (owner-only file, no duplicate keys) listing `did`,
`oldOrigin`, `newOrigin` and `spaceKey` per account, with exact canonical
origins. They print one line per account, numbered by its place in the plan,
and fixed words only: never a DID, host, path or provider text.

`--moved-pds-check PLAN` makes five unauthenticated GET requests per account
through the pinned transport, which refuses private addresses and redirects:
the repo status on both PDSs, whether both origins are the same server, and
whether the new PDS supports Spaces. It opens no vault, so the plan must not
name `brokerConfigFile`.

`--moved-pds-dry-run PLAN` also needs `brokerConfigFile`. It refuses to
start unless it runs as the owner of the vault, its key and their directory,
and unless `COMAIL_INBOX_SHARED_OAUTH` is `0` or `1` like the unit. It runs
only beside a running broker that takes account locks (see below); otherwise
it prints `broker_not_lock_aware` and reads nothing. It reads only an account
whose stored PDS matches `oldOrigin` and whose DID document names `newOrigin`.
If the broker has yet to initialize or migrate the vault or admission registry,
the dry run reports `vault_unavailable`. Retry after broker startup.
It uses the member's stored session in a read-only view that can only list the
member's own mailbox records and read their blobs, and it never revokes or
deletes a session that fails validation (`session=refused`). It prints
`session=alive` with record counts, sizes and a digest over collection, rkey
and CID, or `session=dead`, `session=busy` or `session=unchecked` with a fixed
reason.

The dry run can write only the session's rotated refresh token and its DPoP
nonces, saved in the vault as the broker would save them. It can create the
account's empty lock file. SQLite manages the vault's WAL and shared-memory
sidecars. The dry run makes no writes to a PDS, the admission registry or any
other vault record.

Account locks. The broker creates `account-locks/` next to its mail vault when
it starts, and refuses to start if it cannot. It holds a shared lock on
`account-locks/broker-v1.lock` while it runs and writes its vault's path into
that file; the dry run checks both, so it never runs beside a stopped, killed
or older broker, or against a copy of the vault. Whoever resumes, refreshes,
revokes or deletes an account's session holds that account's lock until done,
so two processes never use, rotate or retire the same session at once. A
request for an account in the mail vault waits at most 30 seconds in total,
including the in-process queue, and then fails as temporarily unavailable. Other accounts are not affected. If a lock
file cannot be used, only that account fails closed. The kernel releases locks
when a process exits. Lock files are one small empty owner-only file per
account, named by a SHA-256 of the DID, and are never deleted; 1,000 accounts
need 1,000 files. Other vaults (calendar, contacts, files) do not use account
locks.

Invocation on the broker host. Do not pass `StateDirectory=` or
`DynamicUser=` to a transient unit: if its user differs, systemd would change
the owner of the live broker's state directory. Run as the vault owner's
numeric UID, with the broker's state and credential directories bound in. The
broker config names files under `/run/credentials/comail-spaces-broker.service`,
so the dry run reads that directory, not its own `LoadCredential=` copies.
Set `COMAIL_INBOX_SHARED_OAUTH` explicitly to the unit's value; when the unit
does not set it, that value is `0`. Do not roll back, redeploy or restart the
broker while a dry run is running. This invocation follows the unit definition
but has not been run on the host; run the probe first.

```sh
unit=comail-spaces-broker
uid=$(stat -c %u /var/lib/private/$unit/oauth.vault)
bin=$(systemctl show -p ExecStart --value $unit | sed -n 's/.*argv\[\]=\([^ ]*\).*/\1/p')
config=$(systemctl show -p ExecStart --value $unit | sed -n 's/.* --config \([^ ;]*\).*/\1/p')
shared=$(systemctl show -p Environment --value $unit | tr ' ' '\n' | sed -n 's/^COMAIL_INBOX_SHARED_OAUTH=//p')
run() {
  systemd-run --pipe --wait --collect -p User="$uid" -p Group="$uid" \
    -p SupplementaryGroups=comail-space-host-read \
    -p BindPaths=/var/lib/private/$unit:/var/lib/$unit \
    -p ReadWritePaths=/var/lib/$unit \
    -p BindReadOnlyPaths=/run/credentials/$unit.service \
    -p Environment=COMAIL_INBOX_SHARED_OAUTH="${shared:-0}" \
    -p NoNewPrivileges=yes -p PrivateTmp=yes -p PrivateDevices=yes \
    -p ProtectSystem=strict -p ProtectHome=yes -p ProtectKernelTunables=yes \
    -p ProtectKernelModules=yes -p ProtectControlGroups=yes -p ProtectHostname=yes \
    -p ProtectClock=yes -p RestrictAddressFamilies="AF_INET AF_INET6" \
    -p RestrictSUIDSGID=yes -p RestrictRealtime=yes -p LockPersonality=yes \
    -p MemoryDenyWriteExecute=yes -p CapabilityBoundingSet= -p AmbientCapabilities= \
    -p SystemCallArchitectures=native -p UMask=0077 "$@"
}
# Probe: both must succeed before the dry run.
run /run/current-system/sw/bin/test -r /run/credentials/$unit.service/inbox-oauth-app-key
run /run/current-system/sw/bin/test -w /var/lib/$unit/account-locks
# The plan: owner-only, owned by the same UID, naming "brokerConfigFile": "$config".
install -m 0600 -o "$uid" -g "$uid" moved-dryrun.json /var/lib/private/$unit/moved-dryrun.json
run "$bin" --moved-pds-dry-run /var/lib/$unit/moved-dryrun.json
rm -f /var/lib/private/$unit/moved-dryrun.json moved-dryrun.json
```

`SupplementaryGroups=comail-space-host-read` is needed only when the unit runs
an independently released binary; the unit has the same setting then.
`--moved-pds-check` needs no vault: run it the same way, or as any user with a
plan file that user owns.

`stage` distinguishes inventory source reads, page construction, summary
creation and response validation. An invalid inventory response has category
`invalid_response` and a fixed `reason`, such as `standard_folders`, `entries`
or `pagination`; all existing validation checks still run. `cause_type` is a
static Go error type, never the error message. `none` means no cause was passed.
Submission server errors retain their underlying bounded classification and
upstream status. Use these fields to locate a failure; an unknown category
still does not establish the cause or justify changing mailbox data.

Inventory pages can contain up to 500 entries. Summary reads use batches of at
most 100 blobs, with the same signed source checked before and after each batch.
The page stays private until every batch succeeds. Known blob-consumer failures
retain only their fixed integrity, resource-limit or invalid-record classification;
private error text is discarded.

Read failures distinguish credential acquisition, the authenticated read and
response verification through fixed `credential`, `transport` and
`response_verification` stages. A transport-stage failure alone does not prove a
network fault. Its `reason` names the kind of failure from typed Go errors:
`connection_reset`, `connection_refused`, `dns`, `tls`, `eof`, `network`,
`credential_closed`, `credential_expired` or `other`. A PDS that answers with
an HTTP error status is not a transport failure; it logs `upstream_http` with
the status. A reader renewal that fails during a read logs its credential step
and HTTP status instead of `transport`. Only a typed SDK verification failure is classified as integrity;
unknown credential and read failures remain `read_failed`.

Credential acquisition errors retain a fixed step such as `credential_session`,
`credential_delegation`, `credential_exchange` or `credential_validation`.
Their fixed `reason` identifies the failed operation, response shape or check;
`upstream_status` retains the HTTP result when one was received. These fields
survive error redaction, but the original cause, response body and credentials
do not cross the provider boundary. They do not by themselves prove expired
consent, an upstream fault or altered data. Authorization and verification
checks and public error responses stay unchanged.
