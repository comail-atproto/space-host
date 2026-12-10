# Testing depths

## Local checks

Build `internal/spacesdk` before testing Go packages (CI uses Go 1.27.4 and Node 26.12.1):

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
