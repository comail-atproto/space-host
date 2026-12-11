# Testing depths

## Local checks

From the repository root, build the Spaces SDK before testing the Go broker.
CI uses Go 1.27.5 and Node 26.12.1. The calendar model tests need no npm dependencies.

```sh
npm --prefix internal/spacesdk ci
npm --prefix internal/spacesdk test
npm --prefix internal/spacesdk run build
go test ./...
go vet ./...
go build ./cmd/...
```

Run the same race checks as CI when changing shared state, browser callbacks
or stored credentials:

```sh
go test -count=1 -race ./internal/memory ./internal/authorityv3 ./internal/oauthcallbackrelay ./internal/authvault ./internal/onboardingbroker
```

## Layers

| What you want to check | Where to start |
| --- | --- |
| Broker behavior and protocol compatibility | The Go suite above includes the [official v3 vectors](../internal/authorityv3/testdata/official-v3/README.md) shared with Inbox. CI also runs `govulncheck ./...` with v1.10.0. |
| Calendar model behavior | Run the [calendar model tests](#calendar-model-tests) with synthetic data. |
| Whether a new broker can recover an interrupted send or IMAP write | Run the [local PDS recovery tests](#local-pds-send-recovery) with a disposable account. |
| Parser failures or changes in CPU and memory use | Run a [bounded fuzz test](#deeper-fuzz-commands) or [local benchmark](#local-benchmarks). |
| Whether Host and Inbox work together | Run the optional [calendar interoperation checks](calendar-qualification.md). |

### Calendar model tests

```sh
npm --prefix fixtures/calendar-spaces test
```

These tests exercise synthetic calendar state and public-event copies. They do
not run a provider or browser. Reference-PDS and cross-service browser
qualification is maintained separately and is not part of public PR validation.

## Public CI

The `go` check in [the workflow](../.github/workflows/ci.yml) installs the pinned
SDK, runs its tests, tests and vets Go packages, builds commands, and checks
selected shared-state packages for races. It uses a GitHub-hosted Linux runner
with read-only repository permissions and no deployment credentials.

The `dependency-security` check runs npm audit and Go vulnerability checks.
Provider and browser integration require separate qualification.

## Fixture ownership

This repository maintains the dependency-free calendar model tests and shared
protocol vectors. Live-provider checks need an operator-supplied disposable
fixture. Never use a real mailbox or account for these tests.

## Atmail mailbox proof

`scripts/test-atmail-mailbox.sh` checks the [Atmail routes](atmail.md) against
the pinned Spaces PDS image in an isolated Docker network. It creates three
synthetic accounts, provisions one Atmail mailbox, publishes a delivery, and
reads it back with verified reads. It also checks that a forged sender is
rejected and that other accounts cannot read the mailbox. The script prints
one JSON object and exits non-zero unless all seven checks are true. CI does
not run it.

```sh
bash scripts/test-atmail-mailbox.sh
```

On an arm64 host, set `PROOF_GOARCH=arm64`. The image is amd64, and an amd64
proof binary can crash under CPU emulation.

## Local PDS send recovery

Run these tests with a disposable local PDS and PLC directory. Use the provider
revision that matches the pinned Spaces SDK. Create a synthetic account and its
private `email.atmos.mailbox/primary` Space. Store `Origin`, `PLCOrigin`, `DID`,
and `AccessJWT` in a local JSON file with mode `0600`. Use loopback HTTP
with literal IP addresses and explicit ports for both origins. Keep the file
out of Git and use synthetic credentials only.

The tests skip when `COMAIL_SUBMISSION_TEST_FIXTURE` is unset.

### Recover an unfinished send

The test uses the real Host engine to compare exact MIME bytes, recover from
lost write replies, and check that retry times survive restart. Two fresh
engines recover an unfinished send. The test fails if an uncertain attempt
becomes eligible for another automatic send.

```sh
COMAIL_SUBMISSION_TEST_FIXTURE=/path/to/local-fixture.json \
  go test ./internal/authorityv3 -run '^TestSubmissionRoundTripAgainstLocalPDS$' \
  -count=1 -timeout=15m -v
```

The operation deadline is 12 minutes. The stock November 5 PDS run took about
10 minutes under local load.

### Recover IMAP message identities

Allow `email.atmos.imapIdentity` in the mailbox declaration. The test drops an
identity write reply and checks two fresh adapters, stable IDs after flag
changes, and new IDs after removal and re-addition. It checks exact message
bytes and an explicit IMAP internal date. A retry that changes the date must
conflict.

```sh
COMAIL_SUBMISSION_TEST_FIXTURE=/path/to/local-fixture.json \
  go test ./internal/authorityv3 -run '^TestIMAPIdentitiesAgainstLocalPDS$' \
  -count=1 -timeout=15m -v
```

The stock November 5 PDS proof passed in 201.693 seconds under local load.

### Replay IMAP folder subscriptions

The test drops a subscription write reply after the PDS commits it. A fresh
engine must replay the operation exactly. The test also checks folder rename
and deletion, unsubscribe after deletion, and replay of the older subscribe
without another PDS write. Subscription records leave the next message UID
unchanged.

```sh
COMAIL_SUBMISSION_TEST_FIXTURE=/path/to/local-fixture.json \
  go test ./internal/authorityv3 -run '^TestIMAPSubscriptionsAgainstLocalPDS$' \
  -count=1 -timeout=15m -v
```

The required PR checks do not run these opt-in tests. Synthetic owner
credentials bypass member OAuth consent. Delegated reads use the production
credential exchange and signed-source verification. These tests cover local
recovery. Hosted consent, SMTP, mail clients, production latency, and release
qualification need separate checks.

## Deeper fuzz commands

Fuzz seeds run as ordinary tests in every `go test ./...` run. Exploratory
fuzzing is an explicit bounded manual command, never scheduled:

```sh
go test ./internal/calendarstate -run '^$' -fuzz '^FuzzCalendarRecordValidation$' -fuzztime 60s
go test ./internal/providers/officialspaces -run '^$' -fuzz '^FuzzCalendarInventoryJSON$' -fuzztime 60s
```

Any crasher found goes in the package's `testdata/fuzz` seed corpus with a
regression case before the finding is closed.

## Local benchmarks

Measure broker reconstruction, registry writes and encrypted-vault reads with
synthetic local data:

```sh
go test ./cmd/comail-spaces-broker ./internal/authvault -run '^$' -bench 'Benchmark(AdmissionRestart|AdmissionRegistryUpdate|RecordReadScaling)$' -benchmem -benchtime=5x
```

These opt-in benchmarks report time and allocations; they impose no CI threshold.
They exclude PDS traffic and active OAuth sessions. Vault record counts are not
account counts, and local results do not establish production capacity.

Compare separate SDK calls for signing and response-MAC preparation with one
combined call, using synthetic keys and no network requests:

```sh
go test ./internal/spacesdk -run '^$' -bench BenchmarkPrivateReadPreparation -benchtime=5x
```

Build the SDK bundle first as described in the README. This benchmark excludes
provider traffic and does not establish mobile loading times.

Measure the first inventory page through the real engine, using the existing
loopback PDS substitute with valid synthetic mailbox records and message blobs:

```sh
go test ./internal/authorityv3 -run '^TestInventoryFirstPageLocalPDS$' -count=1
go test ./internal/authorityv3 -run '^$' -bench '^BenchmarkInventoryFirstPageLocalPDS$' -benchtime=5x -count=3
```

Install the pinned SDK npm packages and build its bundle first. The fixture
requires those packages and skips when they are absent. It contains 200 messages,
one root revision and operation claim per message, and seven standard folders.
Each request asks for the first 100 entries with summaries. Cold samples use a
new reader cache key, a fresh engine and a fresh local identity resolver. Warm
samples reuse a primed engine and caches. Both acquire a fresh synthetic reader
credential per acquisition; this does not model the broker's credential cache.
SDK workers are primed before timing. No artificial network delay is added.

The custom `handler` metric times `ServeHTTP`, including response validation and
JSON encoding. `inventory-read` covers source acquisition, reduction and authority
mapping. Within that read, `origin` measures the real resolver against a local DID
document (or its cache); `credential-exchange`, `signed-head` and `repo-export`
measure credential acquisition and the respective verified request calls. These
calls include SDK work, not just HTTP latency. `inventory-residual` subtracts
those sequential calls from `inventory-read`; it includes reduction, mapping,
cache work and additional seal checks, and is not a pure reducer measurement.

`blob-stream` covers the real concurrent blob reads, credential acquisitions,
summary parsing callbacks and signed-head checks before and after the stream.
`page-and-response` is the handler time outside the inventory read and blob stream.
The standard `ns/op` also includes request construction and test assertions.
The benchmark verifies the response and requires one export, four head reads and
100 blob reads for cold pages, versus no export, one head read and no blob reads
for warm pages. No elapsed-time threshold affects CI.

The test directly admits its exact loopback HTTP target because the production
handler constructor requires HTTPS. It exercises the real authenticated handler,
engine, SDK verification, reduction, blob checks and summaries, but does not test
HTTPS admission, member OAuth consent, a hosted provider, Inbox forwarding or a
browser. Its small messages and single-revision states do not represent mailbox
history or production payload sizes. Compare previous separate fixture probes
only as reference points; do not add their times to these measurements or use
local timings to explain a hosted trace.

## Capacity load test

Build the pinned SDK as above, then run this from the repository root:

```sh
go test -tags capacity ./internal/authorityv3 -run '^TestCapacity$' -count=1 -timeout=60m -v -args -scale .01 -tab-steps 5,10,20,40 -duration 120s -workers 4 -output "$PWD/reports/loadtest-baseline.json"
```

Normal tests exclude the harness. Each step starts fresh processes, warms active
mailboxes with at most four concurrent opens, then measures traffic for
`duration`. Warmup takes additional time.
The command prints a route table and saves JSON after each step. Keep the same
settings and seed when comparing changes. Use `-duration 10m` for the full cold
arrival window; shorter runs include one cold open at time zero and overstate
its share.

Defaults before scaling are 10,000 accounts, 1,000 tabs, 100 first opens in ten
minutes and 6.94 inbound messages/s. `-scale` multiplies those counts and the
inbound rate; counts round up. Mailbox size, latency, workers and time stay fixed.
`-accounts`, `-tabs`, `-cold-opens`, `-inbound`, `-mailbox`, `-duration` and
`-workers` override these inputs. `-tab-steps` gives actual tab counts after
scaling. Mailboxes default to 200 messages; also test `-mailbox 2000`. PDS delay
is 150 ms, with a seeded 5% tail at 1.5 s (`-pds-latency`, `-pds-tail`,
`-pds-slow`, `-seed`).

Requests use real authenticated v3 handlers, the official engine and real Node
SDK workers with production restrictions. Synthetic member authorization and
delegation replace OAuth and vault admission. The fixture reuses the inventory benchmark's mailbox
constructors and signed-repo pattern. Tabs bootstrap, page inventory with
summaries (500 entries per page), open messages about once a minute, and wait for in-memory change
notifications. Inbound mail uses the real store handler, upload, signed writes
and readback, then wakes online tabs. Waiting tabs do not poll. This measures broker traffic, not Inbox, nginx,
browser rendering, push transport or account-admission capacity.

JSON retains request samples, phases, route percentiles, status errors and SDK
calls. Worker queue wait excludes startup; reservation time includes startup and
paired PDS waits. CPU/request uses broker plus reaped-worker `rusage` across the
whole lifetime, including warmup and shutdown. RSS adds the broker maximum to
each worker's maximum: a conservative upper bound, not a simultaneous sample.
Replacement workers can increase it. `-rss-limit` defaults to 3 GB and stops
further steps after a lifetime exceeds the bound; it is not a live limiter.
Simulator and generator resources are excluded.

`-restart` drains requests, closes the listener and workers, waits
`-restart-gap` (500 ms), and starts a fresh broker at the same address. Tabs
reconnect. Connections during downtime fail as ordinary nginx upstream
connections would; there is no socket activation or retry queue. Recovery is
the first complete ten-second window with at least five read completions, no
errors, no read already waiting over 2 s, and p95 below 2 s. A null recovery
time means no qualifying window.
This does not certify inboxd restart behavior.

Read pass requires measured p95 <2 s, p99 <5 s, no errors and memory within the
bound. Warmup latency is separate. The report also gives the largest tested
count with p95 <2 s alone. If the last step passes, increase the steps to find a
failure. Tabs divided by scale is a workload equivalence, not a capacity
prediction. Laptop results do not establish the host's one-minute CPU limit.
Check scaling, percentiles, signed append and message reads with
`go test -tags capacity ./internal/authorityv3 -run '^TestCapacity(Model|Percentiles|SignedMailbox|InboundUsesStoreHandler)$'`.
