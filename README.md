# Comail Space Host

Space Host runs `comail-spaces-broker`, the Go service connecting Comail Inbox
and Relay to private AT Protocol Spaces on each member's personal data server
(PDS). It stores encrypted OAuth grants in an owner-only local vault and
verifies signed commits and blobs before returning mailbox or groupware data.

In [Inbox's PDS-only mode](https://github.com/comail-atproto/inbox/blob/main/docs/pds-mail.md#pds-only-delivery-and-smtp-submission)
(`webmailBackend=pdspace`), Inbox reads and writes the PDS through Space Host
and Relay delivers outgoing SMTP mail. In Stalwart mode, Stalwart serves a
rebuildable JMAP and IMAP projection from the PDS.

## Documentation

- [Architecture](docs/architecture.md) — authority boundary, official Spaces v3 transport, and data model
- [Mailbox operations](docs/mailbox-operations.md) — admission, group mail, staging fixtures, inventory, and PDS moves
- [Vault storage and rollback](docs/vault-storage.md) — encrypted SQLite vault, capacity limits, and backups
- [Metrics and worker scheduling](docs/metrics-and-scheduling.md) — work classes, SDK isolates, and Prometheus metrics
- [Warm broker restarts](docs/warm-cache.md) — RAM-only snapshot and summary cache handoff
- [Testing](docs/testing.md) — `-race` checks, synthetic PDS probes, fuzzing, and benchmarks
- [Threat model](docs/threat-model.md) — protected assets, trust boundaries, and failure policy
- **Groupware & extensions**: [Calendar](docs/calendar-personal-spaces.md), [Calendar invitations](docs/calendar-invitations.md), [Contacts](docs/personal-contacts-spaces.md), [Private files](docs/private-files.md), [dropb.at files](docs/dropbat-files.md), [AT Drive documents](docs/atdrive-documents.md), [Member settings](docs/member-settings.md), [Atmosphere Mail](docs/atmosphere-mail.md), [Atmail](docs/atmail.md), and [Space change hints](docs/space-change-hints.md)

## Local checks

Requires the Go version in [go.mod](go.mod) and Node.js 24+ with npm (CI pins
the exact version in [ci.yml](.github/workflows/ci.yml)). On macOS, put GNU
`head` on `PATH` before running the embedded SDK tests.

```sh
npm --prefix internal/spacesdk ci
npm --prefix internal/spacesdk test
npm --prefix internal/spacesdk run build
go test ./...
go vet ./...
go build ./cmd/...
```

See [docs/testing.md](docs/testing.md) for `-race` checks, synthetic PDS probes,
recovery tests, and security scans.

## Repository layout

- [`cmd/comail-spaces-broker`](cmd/comail-spaces-broker) — broker service, HTTP listeners, metrics, and offline CLI commands
- [`cmd/comail-pds-lab`](cmd/comail-pds-lab) — provider certification CLI
- [`internal/onboardingbroker`](internal/onboardingbroker) & [`internal/oauthclient`](internal/oauthclient) — sign-in admission, pinned HTTPS transport, and OAuth sessions
- [`internal/authorityv3`](internal/authorityv3), [`internal/providers`](internal/providers), & [`internal/mailboxstate`](internal/mailboxstate) — `/authority/v3/*` operations, CAR/commit verification, and mailbox recovery
- [`internal/calendarapi`](internal/calendarapi), [`internal/contactapi`](internal/contactapi), [`internal/fileapi`](internal/fileapi), [`internal/atmailapi`](internal/atmailapi), & [`internal/settingsapi`](internal/settingsapi) — groupware, settings, and Atmail endpoints
- [`internal/spacesdk`](internal/spacesdk) — embedded Node isolate worker pool

## Building and deployment

CI runs Go, race, SDK, Nix `vendorHash`, `osv-scanner`, `npm audit`, and
`govulncheck` gates ([ci.yml](.github/workflows/ci.yml)). Pushes to `main` build
a Linux amd64 release archive via [`scripts/build-release.sh`](scripts/build-release.sh).
Deployments use the NixOS module in [`flake.nix`](flake.nix) and keep runtime
secrets outside Git and `/nix/store`.

## Contributing, security, and license

See [CONTRIBUTING.md](CONTRIBUTING.md), [AI_POLICY.md](AI_POLICY.md), and
[SECURITY.md](SECURITY.md). Licensed under `AGPL-3.0-or-later` ([LICENSE](LICENSE)).
