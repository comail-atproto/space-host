# Comail Space Host

Space Host runs `comail-spaces-broker`, the Go service that connects Comail
Inbox and Relay to private AT Protocol Spaces on each member's personal data
server (PDS). The PDS stores message bytes, folders, flags, IMAP UIDs, and
optional Calendar, Contacts, Files, and Atmail records; the broker stores
encrypted OAuth grants in an owner-only local vault and verifies signed commits
and blobs before returning mailbox data.

In [Inbox's PDS-only mode](https://github.com/comail-atproto/inbox/blob/main/docs/pds-mail.md#pds-only-delivery-and-smtp-submission)
(`webmailBackend=pdspace`), Inbox reads and writes the PDS through Space Host
and Relay delivers outgoing SMTP mail. In Stalwart mode, Stalwart serves a
rebuildable JMAP and IMAP projection from the PDS.

Moving a personal account to another PDS? [Copy its private Spaces](docs/mailbox-operations.md#copy-private-data-before-moving-a-pds-account)
before switching servers. The transfer tool can resume an interrupted copy.

## Local checks

Requires the Go version in `go.mod` and Node.js 24 or later with npm (CI uses
the version in `ci.yml`). On macOS, put GNU `head` on `PATH` before running the embedded SDK
tests.

Build and test from the repository root:

```sh
npm --prefix internal/spacesdk ci
npm --prefix internal/spacesdk test
npm --prefix internal/spacesdk run build
npm --prefix fixtures/calendar-spaces test
go test ./...
go vet ./...
go build ./cmd/...
```

Run shared-state race checks with:

```sh
go test -count=1 -race \
  ./internal/memory \
  ./internal/authorityv3 \
  ./internal/oauthcallbackrelay \
  ./internal/authvault \
  ./internal/onboardingbroker
```

See [docs/testing.md](docs/testing.md) and
[fixtures/calendar-spaces/README.md](fixtures/calendar-spaces/README.md) for
synthetic PDS probes, recovery tests, and dependency checks.

### Code layout

- [`cmd/comail-spaces-broker`](cmd/comail-spaces-broker): configuration, HTTP
  listeners, Prometheus metrics, warm-cache handoff, and offline
  certificate-transition / moved-PDS commands.
- [`cmd/comail-pds-lab`](cmd/comail-pds-lab): provider certification and
  recovery probe CLI.
- [`internal/onboardingbroker`](internal/onboardingbroker) and
  [`internal/oauthclient`](internal/oauthclient): sign-in admission, pinned
  no-redirect HTTPS transport, and encrypted vault session management.
- [`internal/authorityv3`](internal/authorityv3),
  [`internal/providers`](internal/providers), and
  [`internal/mailboxstate`](internal/mailboxstate): scoped `/authority/v3/*`
  operations, signed CAR/commit verification, and mailbox recovery.
- [`internal/calendarapi`](internal/calendarapi),
  [`internal/contactapi`](internal/contactapi),
  [`internal/fileapi`](internal/fileapi), and
  [`internal/atmailapi`](internal/atmailapi): groupware and default-off Atmail
  authority endpoints.
- [`internal/spacesdk`](internal/spacesdk): embedded Node isolate worker pool.

## Key contracts

- **Admission and authority boundary**: Login verifies the member's DID, PDS,
  and exact mailbox Space. `/authority/v3/*` defaults off and requires a
  distinct bearer token from onboarding, submission, and certification tokens.
  Mail on the PDS is access-controlled plaintext; OAuth grants never leave the
  broker's encrypted vault. See [Architecture](docs/architecture.md) and
  [Mailbox operations](docs/mailbox-operations.md).
- **Groupware and shared Inbox OAuth**: `services.comail-spaces-broker.inboxLogin`
  enables combined Mail, Calendar, Contacts, and Files consent (clear
  `ATMOS_FEATURE_MOBILE_DIDS` before enabling it). Pair `inboxSharedOAuthKeyFile`
  with `COMAIL_INBOX_SHARED_OAUTH=1` only after `/oauth-client-metadata.json` is
  routed and verified; the broker falls back to per-account OAuth clients if a
  provider rejects the root client before consent.
- **dropb.at files**: A member can connect their own dropb.at files and read
  them in Comail Files. If they allow it, they can also change them there. Inbox
  decides who can, and both flags are off by default. See [dropb.at files](docs/dropbat-files.md).
- **Changes made outside Inbox**: An optional private jetstream-spaces service
  lets Space Host tell Inbox which mailbox to read again. See
  [Space change hints](docs/space-change-hints.md).
- **Verification and IMAP state**: Message writes verify repository metadata and
  read back the stored blob. Snapshot, inventory, and message reads allow up to
  2 minutes for provider verification plus 15 seconds for response transfer
  (raising the 45-second default write timeout when `proofTimeoutSeconds + 15s`
  exceeds it). `email.atmos.imapIdentity` stores `UIDVALIDITY` and folder UIDs.
- **Capacity, SQLite vault, and rollback**: The default admission limit is
  12,000 accounts (`accountLimit` configurable up to 100,000; new accounts
  receive `admission_full` at the limit while existing accounts keep working,
  reported via `comail_space_host_admitted_accounts_limit`). Admissions, OAuth
  sessions, and application credentials use separate encrypted SQLite rows; the
  first open migrates the legacy vault and retains `<vaultFile>.legacy`.
  **Older releases cannot read the SQLite vault, even with one account.**
  Restoring `<vaultFile>.legacy` loses later admissions and token updates and
  may require users to sign in again; see
  [vault storage and rollback](docs/vault-storage.md).
- **Worker scheduling, metrics, and SDK isolates**: `GET /metrics` runs on the
  loopback listener with fixed labels and must stay private behind reverse
  proxies (`comail_space_host_sdk_workers_busy`,
  `comail_space_host_sdk_workers_limit`,
  `comail_space_host_http_requests_in_flight`). Interactive requests run ahead
  of background work (`X-Comail-Work-Class`: `interactive`, `background`, or
  `delivery`; background and delivery together use at most one quarter of
  workers, minimum one). Interactive SDK calls wait up to 1 s and background
  calls up to 250 ms before returning 503 with `Retry-After` (`1` or `2` s);
  inbound delivery has no queue wait budget, and callers must reconcile writes
  before retrying (`comail_space_host_sdk_queue_wait_seconds`,
  `comail_space_host_sdk_shed_total`). Calls within one member store or read lease share a Node
  isolate, while unleased calls run in a fresh isolate; set `COMAIL_SPACES_ISOLATE_TUNING=off` to disable compiled code
  caching and compact elliptic-curve tables.

Outbound metrics on the same private endpoint contain no host, DID or member
labels. `comail_space_host_outbound_requests_total{route,status}` counts pinned
HTTP attempts, including OAuth and DID-directory traffic. Routes are
`credential_exchange` (delegation and authorization), `head_read`,
`repository_export` (including repository operations), `blob_read`, `write`,
`did_resolution` and `other`. Statuses are `2xx`, `429`, `other_4xx`, `5xx`,
`transport_error` and `other` (including redirects). Retries made by callers
count again; internal HTTP replays add a `transport_error` attempt for the
preceding send with no usable response. Transport failures can occur before a
request reaches the server; response-body failures after headers retain the
HTTP status.

`comail_space_host_pds_busiest_origin_requests_5m` reports the most attempts to
one configured or discovered PDS origin in the rolling five-minute window,
including requests still in flight. `comail_space_host_pds_origins_5m` counts
contacted PDS origins.
Requests to a separate DID directory or OAuth issuer appear in the totals but
do not count as PDS traffic. The window retains the boundary second, so it can
overcount by less than one second. Process restarts reset all measurements;
allow five minutes before treating a new process's window as complete.

Tracking retains at most 1,024 destination hashes for the process lifetime
(about 2.5 MiB of request buckets). Excess destinations share one overflow
bucket. When `comail_space_host_outbound_overflow_requests_5m` is positive,
treat the busiest-origin gauge as an upper bound and the origins gauge as
tracked origins plus one overflow bucket, rather than an exact distinct count.
The request path updates atomics; origin binding happens at client construction
and window sums happen during scrapes. No request, credential or response
content is retained by these metrics.

For an observed population of `M` admitted members with busiest-origin count
`B`, estimate `B * N / M` requests per five minutes at `N` members, assuming
the same activity, mailbox mix and concentration of members by PDS origin.
Compare that estimate with the provider's confirmed limit, allowing headroom
for other traffic from the same IP. Do not divide by the number of origins:
they can carry very different loads. During multiple broker processes sharing
an outbound IP, sum their busiest-origin gauges for a conservative bound;
their origin counts cannot be added to find a distinct total.

## Building and deployment

CI runs Go, race, SDK, calendar-model, Nix `vendorHash`, `osv-scanner`,
`npm audit`, and `govulncheck` gates on GitHub-hosted runners. Pushes to `main`
upload a Linux amd64 release archive (`space-host-release`) built via
`bash scripts/build-release.sh <output-dir>`, then publish it as the next patch
release unless only docs or workflows changed. Deployments use the NixOS module
in [`flake.nix`](flake.nix) and keep runtime secrets outside Git and `/nix/store`.
For RAM-only cache recovery across restarts and release handoffs, see
[warm broker restarts](docs/warm-cache.md).

For isolated staging fixtures, set both `COMAIL_SPACES_FIXTURE_DOMAIN` and
`COMAIL_SPACES_FIXTURE_BROKER_ORIGIN` in operator configuration; the broker
restricts fixture mode to at most two explicitly configured synthetic mailboxes.

## Contributing, security, and license

See [CONTRIBUTING.md](CONTRIBUTING.md), [AI_POLICY.md](AI_POLICY.md), and
[SECURITY.md](SECURITY.md). Licensed under GNU AGPL v3.0 or later
(`AGPL-3.0-or-later`; see [LICENSE](LICENSE)).
