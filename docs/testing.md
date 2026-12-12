# Testing depths

## Local checks

From the repository root, build `internal/spacesdk` before testing Go packages.
CI uses Go 1.27.5 and Node 26.12.1.

```sh
npm --prefix internal/spacesdk ci
npm --prefix internal/spacesdk test
npm --prefix internal/spacesdk run build
go test ./...
go vet ./...
go build ./cmd/...
go test -count=1 -race ./internal/memory ./internal/authorityv3 ./internal/oauthcallbackrelay ./internal/authvault ./internal/onboardingbroker
```

## Layers

| Check | Entry point |
| --- | --- |
| Broker protocol vectors and vulnerability scan | `go test ./...` (includes [official v3 vectors](../internal/authorityv3/testdata/official-v3/README.md)) and `go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...` |
| Calendar reducer models | [Calendar model tests](#calendar-model-tests) |
| Send and IMAP write recovery | [Local PDS send recovery](#local-pds-send-recovery) |
| Fuzzing and CPU/allocation profiles | [Deeper fuzz commands](#deeper-fuzz-commands) and [Local benchmarks](#local-benchmarks) |
| Cross-service Host + Inbox checks | [docs/calendar-qualification.md](calendar-qualification.md) |

### Calendar model tests

```sh
npm --prefix fixtures/calendar-spaces test
```

Exercises synthetic calendar reduction and public-event copies offline without npm install, a provider, or a browser.

## Public CI

[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) runs `go` (SDK tests/build, calendar models, `go test ./...`, `go vet ./...`, `go build ./cmd/...`), `race`, `Check Nix Go modules` (PRs), and `dependency-security` (OSV, `npm audit --audit-level=high`, `govulncheck`) on read-only GitHub-hosted Linux runners without deployment credentials.

## Fixture ownership

This repository owns the dependency-free calendar model suite and shared protocol vectors. Live-provider tests require an operator-supplied disposable fixture with synthetic accounts only.

## Atmail mailbox proof

Runs an isolated Docker proof against the pinned Spaces PDS image (3 synthetic accounts, Atmail provisioning, verified delivery/readback, forged-sender rejection, and cross-account read isolation; prints JSON and requires all 7 checks to pass):

```sh
bash scripts/test-atmail-mailbox.sh
```

Set `PROOF_GOARCH=arm64` on arm64 hosts to avoid amd64 binary emulation crashes. Not run in CI.

## Local PDS send recovery

Requires a disposable local PDS/PLC matching the pinned Spaces SDK, a synthetic `email.atmos.mailbox/primary` Space, and a `0600` JSON file outside Git containing loopback IP `Origin`, `PLCOrigin`, `DID`, and `AccessJWT`. Skips when `COMAIL_SUBMISSION_TEST_FIXTURE` is unset and does not cover hosted OAuth consent or SMTP.

```sh
# Unfinished send recovery, exact MIME bytes, lost write replies, and no automatic resend of uncertain attempts:
COMAIL_SUBMISSION_TEST_FIXTURE=/path/to/local-fixture.json \
  go test ./internal/authorityv3 -run '^TestSubmissionRoundTripAgainstLocalPDS$' -count=1 -timeout=15m -v

# IMAP UID stability across flag changes, fresh UID on re-add, and internal-date conflict checks (declare email.atmos.imapIdentity):
COMAIL_SUBMISSION_TEST_FIXTURE=/path/to/local-fixture.json \
  go test ./internal/authorityv3 -run '^TestIMAPIdentitiesAgainstLocalPDS$' -count=1 -timeout=15m -v

# IMAP folder subscription replay across lost replies, rename, and delete without advancing message UIDs:
COMAIL_SUBMISSION_TEST_FIXTURE=/path/to/local-fixture.json \
  go test ./internal/authorityv3 -run '^TestIMAPSubscriptionsAgainstLocalPDS$' -count=1 -timeout=15m -v
```

## Deeper fuzz commands

Fuzz seeds run during `go test ./...`. Run bounded manual fuzzing with:

```sh
go test ./internal/calendarstate -run '^$' -fuzz '^FuzzCalendarRecordValidation$' -fuzztime 60s
go test ./internal/providers/officialspaces -run '^$' -fuzz '^FuzzCalendarInventoryJSON$' -fuzztime 60s
```

Add any crasher to `testdata/fuzz` with a regression test before closing the finding.

## Local benchmarks

Opt-in synthetic benchmarks impose no CI threshold and exclude hosted network latency (build `internal/spacesdk` first):

```sh
go test ./cmd/comail-spaces-broker ./internal/authvault -run '^$' -bench 'Benchmark(AdmissionRestart|AdmissionRegistryUpdate|RecordReadScaling)$' -benchmem -benchtime=5x
go test ./internal/spacesdk -run '^$' -bench BenchmarkPrivateReadPreparation -benchtime=5x
go test ./internal/authorityv3 -run '^TestInventoryFirstPageLocalPDS$' -count=1
go test ./internal/authorityv3 -run '^$' -bench '^BenchmarkInventoryFirstPageLocalPDS$' -benchtime=5x -count=3
```

`BenchmarkInventoryFirstPageLocalPDS` reads the first 100 entries with summaries from a 200-message, 7-folder loopback fixture (1 export, 4 head reads, and 100 blob reads cold vs 0 exports, 1 head read, and 0 blob reads warm), reporting `handler`, `inventory-read` (`origin`, `credential-exchange`, `signed-head`, `repo-export`, `inventory-residual`), `blob-stream`, and `page-and-response`.

Summary pages fetch blobs only for the requested entries. Up to 500 missing
blobs share one signed-head check before and after the stream. Four readers
share the pending work, so a slow response does not reserve later blobs.
Each client permits four concurrent inventory blob readers across its pages.
Slots cover body reads, callbacks and the extra readers' credential exchanges.
A separate global budget permits 64
readers across clients, so one member's slow downloads do not consume the whole
budget. This permits up to 640 MiB of accepted raw blob data before allocation overhead
and parsing; it is not a bound on total broker memory. SDK admission, priority
and shedding keep their existing limits. Summaries stay private until the final
head check succeeds.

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
the largest N worker maxima, where N is the configured pool size. This is a
conservative upper bound, not a simultaneous sample. `-rss-limit` defaults to
3 GB and stops further steps after a lifetime exceeds the bound; it is not a
live limiter. Simulator and generator resources are excluded.

`sdk_by_route.actions` counts calls started in Node by SDK action. Common Go
verification does not increment these counts. `calls` also includes failed
SDK reservations. `reservations`, `all_queue_seconds` and `max_queue_seconds`
include Go STAR admission as well as Node admission; queue time excludes worker
startup. Healthy Node processes retire after five minutes without a reservation
and start again on demand. Retirement
does not stop active calls or leases. Worker RSS is not capped: a V8 heap limit
would not bound native memory, buffers or all isolates in a process.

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

## Go paired-read verification

Private commit, record, repoOps and STAR reads use Go preparation and a Go verifier
for common canonical responses. Credential validation also uses Go for the common
SDK credential profile. Other encodings and failed fast checks go through the
pinned SDK with the original bytes and sealed inputs. STAR fallback keeps the
same target, fresh key share and response secret. Set
`COMAIL_SPACES_READ_VERIFY=sdk` to select the original paired SDK path and SDK
credential validation. Changing this process environment setting requires a
broker restart, without a release.

The parity suite compares acceptance and exact output with the installed SDK.
It also requires common successful responses to finish in Go. Run it and bounded
mutation fuzzing after building the SDK:

```sh
go test ./internal/spacesdk -run '^TestGo' -count=1
go test ./internal/spacesdk -run '^$' -fuzz '^FuzzGoReadParity$' -fuzztime=60s -parallel=2
go test ./internal/spacesdk -run '^$' -fuzz '^FuzzGoSTARParity$' -fuzztime=60s -fuzzminimizetime=100ms -parallel=2
go test ./internal/spacesdk -run '^$' -fuzz '^FuzzGoCredentialParity$' -fuzztime=60s -parallel=2
COMAIL_SPACES_LARGE_PARITY=1 go test ./internal/spacesdk -run '^TestGoSTARAdapterLimits$' -count=1 -timeout=15m
```

STAR verification holds one existing SDK admission slot, including across SDK
fallback, so parallel cold opens keep the configured concurrency bound. No Node
process starts for a common Go success. The existing busy-worker metric counts
these verification slots.

STAR input is parsed one bounded frame at a time. The Go subset retains up to
16 MiB of original input in RAM for replay. If that prefix fills, the SDK receives
the prefix followed by the remaining stream. A prefix limit is never treated as
proof of EOF. Existing SDK frame, record-count and byte limits still apply. No
archive bytes are written to disk.

The environment switch leaves current-head acquisition, pre/post revision
comparisons, complete snapshot/set-hash checks and transport policy in their
existing callers. A record MAC alone is not a commit membership proof.
