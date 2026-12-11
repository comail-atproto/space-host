# Comail Space Host

Space Host runs `comail-spaces-broker`, which stores mail in a private AT
Protocol Space on the member's personal data server (PDS). The PDS holds the
original message bytes, folders, and flags. The broker holds the OAuth grants it uses
to access the Space.

In
[Inbox's PDS-only mode](https://github.com/comail-atproto/inbox/blob/main/docs/pds-mail.md#pds-only-delivery-and-smtp-submission)
(`webmailBackend=pdspace`), Inbox uses the PDS directly and Relay delivers
outgoing mail. In Stalwart mode, Stalwart serves a rebuildable mailbox copy
over JMAP and IMAP and queues outgoing SMTP mail. Inbox can accept a message
before that copy catches up.

| Task | Start here |
| --- | --- |
| Build the broker or run tests | [Local checks](#local-checks) and the [testing guide](docs/testing.md) |
| Understand where mail lives and how the broker verifies it | [Architecture](docs/architecture.md) |
| Configure sign-in, read a mailbox, or recover access | [Mailbox operations](docs/mailbox-operations.md) |

## Production boundary

The broker admits an account by checking the member's verified DID, PDS, and
exact mailbox Space at login. A compatible PDS does not need advance
registration. Operators can require a verified provider certification report by
pinning its SHA-256 digest. The authority API at `/authority/v3/*` defaults off
and requires a separate bearer token. Enabling it does not activate a Relay
binding. Mail on the PDS is access-controlled plaintext.

Mail-only login requests consent for the member's private mailbox and its mail
records. Existing grants keep their original permissions until the member signs
in again. The optional full Inbox profile adds Calendar, Contacts, and Files.
Shared calendar invitations and membership changes need separate consent. See
[admission and consent](docs/mailbox-operations.md#admission-and-consent) for
the scope of each grant, provider checks, and rollback.

## Development

### Local checks

Use Go 1.27.5 or later and Node.js 24 or later with npm. On macOS, put GNU `head`
on your `PATH` to avoid timeouts in the SDK tests. See the
[testing guide](docs/testing.md) for the CI toolchain versions and race checks.

From the repository root, install and build the pinned Spaces SDK before running
Go checks.

```sh
npm --prefix internal/spacesdk ci
npm --prefix internal/spacesdk run build
go test ./...
go vet ./...
go build ./cmd/...
```

The [calendar model tests](fixtures/calendar-spaces/README.md) run with Node
and synthetic data. The [local PDS recovery tests](docs/testing.md#local-pds-send-recovery)
accept an operator-supplied disposable fixture. Cross-service browser and
reference-provider qualification is maintained separately.

The [calendar testing guide](docs/calendar-qualification.md) describes optional cross-service checks.

### Where to change the code

- [`cmd/comail-spaces-broker`](cmd/comail-spaces-broker) loads configuration,
  wires the broker, and serves its HTTP endpoints.
- [`internal/onboardingbroker`](internal/onboardingbroker) and
  [`internal/oauthclient`](internal/oauthclient) handle sign-in and provider grants.
- [`internal/authorityv3`](internal/authorityv3) handles scoped Space operations.
  [`internal/providers`](internal/providers) handles provider transport, and
  [`internal/mailboxstate`](internal/mailboxstate) handles mailbox recovery.
- [`internal/spacesdk`](internal/spacesdk) contains the Node worker that the Go
  broker embeds. [`internal/contracts`](internal/contracts) tests the lexicons.
- [`cmd/comail-pds-lab`](cmd/comail-pds-lab) probes provider and recovery behavior.

### Calendar and groupware configuration

Use `services.comail-spaces-broker.inboxLogin` for combined Mail, Calendar,
Contacts, and Files consent. Enable the authority API and configure Calendar,
Contacts, and Files per account. Publish their Space declarations and qualify
the provider before enabling the profile. Set up the Inbox resource bridges to
use those features.

`ATMOS_FEATURE_MOBILE_DIDS` adds Calendar consent to Mail for selected accounts.
Clear the cohort setting before enabling the full profile.

### Shared Inbox OAuth client

Enable `inboxLogin` to use the shared OAuth client. Set
`inboxSharedOAuthKeyFile` to the file that holds the existing Inbox
application's P-256 key. The module loads it as a systemd credential. Route the
public root `/oauth-client-metadata.json` to the broker only after verifying
that the broker document has the existing public key, redirects, and
permissions. The metadata adds the Spaces callback and fixed Space keys for the
primary mailbox, Calendar, Contacts, and Files. The provider resolves
`authority=self` to the member's DID during authorization.

Set `COMAIL_INBOX_SHARED_OAUTH=1` on the broker after verifying the public
metadata route and provider consent and refresh. New primary-mailbox sign-ins
try the root client on every PDS. If the provider rejects the client or its
permissions before consent, the broker retries with the existing account client.
Deployments using `inboxSharedOAuthProviders` can still select particular origins.
To pause new shared grants, clear the environment variable and provider list.
Keep the root and per-account routes and keys available for existing grants.

See
[groupware configuration](docs/mailbox-operations.md#calendar-and-groupware-configuration)
for the NixOS options, credential files, per-account routes, and precautions
when rolling back timestamped writes.

### Metrics

The broker exposes `GET /metrics` on its loopback listener. Keep it private at
every reverse proxy. The request counter uses fixed labels for the service
surface, HTTP method, and response code. The request duration histogram uses
fixed labels for the service surface and HTTP method only. Both exclude account
identities, credentials, raw paths, and query strings. The in-flight gauge
counts active requests by service surface. Health checks and scrapes are
excluded from these counts.

## Saving incoming mail

When saving a message, the broker verifies the repository metadata and reads
back the new blob. Full recovery reads the stored message bodies.

Full snapshots, inventory reads, and selected message reads have up to two
minutes for the provider read and verification, plus up to 15 seconds to write
the response. Shorter request deadlines still apply. The server's default write
timeout is 45 seconds. It increases if `proofTimeoutSeconds` plus 15 seconds
exceeds that default.

The inventory API lists metadata or looks up one message. The first page and
each lookup check the current signed commit. A continuation can reuse the same
verified snapshot for up to 30 seconds. See
[mailbox inventory](docs/mailbox-operations.md#read-mailbox-inventory) for capability
headers and paging rules.

## IMAP identities in PDS

The broker stores `UIDVALIDITY` and per-folder message UIDs in
`email.atmos.imapIdentity`. Changing flags preserves a message's UID. Removing a
message from a folder and adding it again assigns a new UID. Recovery reads
these assignments from the PDS.

Inbox can
[serve IMAP over TLS in PDS-only mode](https://github.com/comail-atproto/inbox/blob/main/docs/standalone-inbox.md#imap).
Before enabling the listener, check client access and recovery against a
connected mailbox. The mailbox must declare the IMAP records and grant the
broker access.

Space Host rejects new subscription writes and reuse of a previously created
folder name until the provider can protect older readers. For routes, batch
limits, conflict handling, and rollback requirements, see
[IMAP identities](docs/mailbox-operations.md#imap-identities-in-pds).

## Broker capacity

The default admission limit is 12,000 accounts. Set `accountLimit` in the broker
configuration to change it, up to 100,000. New accounts receive `admission_full`
at the limit; existing accounts keep working. The capacity endpoint and
`comail_space_host_admitted_accounts_limit` report the configured limit.

Admissions, OAuth sessions, and application credentials use separate encrypted
SQLite rows. A credential or handle update does not rewrite other accounts.
The first open migrates the legacy vault and retains `<vaultFile>.legacy`.
**Older releases cannot read the SQLite vault, even with one account.** Restoring
the legacy backup loses later admissions and token updates and may require users
to sign in again. See [vault storage and rollback](docs/vault-storage.md) before
upgrading or reverting this storage change.

Those accounts share an SDK worker pool. Compare
`comail_space_host_sdk_workers_busy` with `comail_space_host_sdk_workers_limit`
to see how many workers are occupied. Use
`comail_space_host_http_requests_in_flight` for active requests by route
surface.

Interactive requests go before queued background work. Background work and
inbound delivery together use at most one quarter of the workers, with a
minimum of one. This leaves workers available for interactive requests when
the pool has at least two workers. An occupied worker finishes its current call.
The authenticated Inbox client sends `X-Comail-Work-Class` as `interactive`,
`background` or `delivery`; the hint changes scheduling only, never access.
Without the header, snapshot and Relay submission routes use background
priority, message store uses delivery priority, and other routes use interactive
priority.

An interactive SDK call can wait up to 1 s for a worker, and background work
up to 250 ms. Past that budget the
broker returns 503 with `Retry-After: 1` or `2` seconds. Inbound delivery has no
queue wait budget; its request deadline still applies. Inbox defers SMTP with
451 if it cannot confirm a save. Callers must reconcile writes before retrying,
since a write may complete before its readback waits for a worker.
`comail_space_host_sdk_queue_wait_seconds` and
`comail_space_host_sdk_shed_total` use only the three fixed class labels.

Each SDK call runs in its own fresh Node isolate. To make each isolate cheaper,
a worker process compiles the SDK bundle once and gives every isolate a copy of
the compiled code, and the SDK builds smaller elliptic-curve tables. If Node
rejects the compiled code, for example after a Node upgrade, the broker logs
`Node rejected the SDK code cache` once and calls still work, more slowly. To
turn both off, set `COMAIL_SPACES_ISOLATE_TUNING=off` for the broker and
restart it. Calls still get a fresh isolate each.

## Building and deployment

For RAM-only cache recovery across restarts and release handoffs, see
[warm broker restarts](docs/warm-cache.md).

Public CI tests the broker on GitHub-hosted runners. Each push to `main` with
passing checks produces a Linux amd64 archive with a checksum and source commit
in the `space-host-release` workflow artifact. Run `bash scripts/build-release.sh
<output-directory>` on Linux after building the Spaces SDK to package a local
checkout. Use the NixOS module in `flake.nix` to configure your deployment. Keep
runtime credentials outside Git and the Nix store.

### Private staging fixture

The fixture defaults to the reserved `fixture.example` domain. To use a different
isolated staging fixture, have the operator set both
`COMAIL_SPACES_FIXTURE_DOMAIN` and `COMAIL_SPACES_FIXTURE_BROKER_ORIGIN` in the
broker service environment. Keep these pins in operator configuration. The
broker compares its configured PDS, PLC, metadata and return origins with the
pins and limits the fixture to one or two explicitly configured synthetic
primary mailboxes.

### Older installations

HappyView is retired. Keep its database and encrypted secret history for
recovery. Restoring it requires the earlier broker archive and changes in Inbox
and infrastructure. See
[HappyView recovery](docs/mailbox-operations.md#recover-an-older-happyview-installation)
and the [legacy provider contract](docs/architecture.md#legacy-v2-provider-contract). The separate
[Habitat transport](docs/habitat-mailbox-transport.md) has interoperability
tests and still requires broker integration and managed-service certification.
The original `comail-pds-lab` proof does not deploy Space Host.

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) for the review and test requirements.
[AI_POLICY.md](AI_POLICY.md) covers AI-assisted contributions. Report
vulnerabilities privately through [SECURITY.md](SECURITY.md). Track contributions in GitHub issues.

## License

Copyright Comail contributors. Space Host is licensed under the GNU Affero
General Public License, version 3 or (at your option) any later version
(`AGPL-3.0-or-later`). See [LICENSE](LICENSE). Dependencies and third-party
material retain their own licenses and notices.
