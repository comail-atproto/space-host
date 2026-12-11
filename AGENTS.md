# Comail Space Host

`comail-spaces-broker` is the native AT Protocol Spaces broker for Comail. Every deployment defaults off and serves only explicitly provisioned DIDs and Spaces.

Safety invariants:

- Keep OAuth grants encrypted in the owner-only vault; never log credentials or place them in Git or Nix store paths.
- Request input must never select an unconfigured mailbox or Space target.
- Authenticated HTTP requests never follow redirects; production requires certificate-verified HTTPS and loopback HTTP exists only in tests.
- Public CI never deploys; keep operator credentials and deployment configuration outside this repository.
- Tests use synthetic identities and message bytes only.

Build `internal/spacesdk` before running Go tests or `go vet`, write a failing test before changing behavior, and format Go code with `gofmt`. Follow `CONTRIBUTING.md`, `AI_POLICY.md`, and the issue and PR templates. Write prose in plain English (ASD-STE100 or Simple English Wikipedia style).

## Dependencies

Use unmodified upstream dependencies with release pins, lockfiles, and checksums. Do not add vendored packages, dependency forks, package-manager overrides, source patches, or install-time rewrites; keep Comail integration in adapters. Bulwark, Habitat, and Push Relay are the only application-fork exceptions, and new exceptions require maintainer approval.
