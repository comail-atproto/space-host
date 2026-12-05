# Comail Space Host

This is the separately deployable native Spaces broker for Comail. It
is production-capable code, but every deployment remains default-off and
limited to explicitly provisioned DIDs and spaces.

Safety invariants:

- OAuth grants remain encrypted in the broker's owner-only vault. Never log
  credentials or put them in Git or Nix store paths.
- One process may serve multiple explicitly configured mailboxes, but request
  input can never select an unconfigured target.
- Authenticated HTTP requests never follow redirects. Production requires
  certificate-verified HTTPS; loopback HTTP exists only in tests.
- Public CI does not deploy. Keep operator credentials and deployment configuration
  outside this repository.
- Tests use synthetic identities and message bytes only.

Follow the local checks in `CONTRIBUTING.md`. Build the Spaces SDK before
running Go tests or vet. Write a failing test before changing behavior and format
Go changes with `gofmt`.

Follow `CONTRIBUTING.md`, `AI_POLICY.md`, and the repository issue and PR
templates for contribution, comment, and review requirements.

Write all prose in plain English. Follow ASD-STE100 Simplified Technical English
or Simple English Wikipedia style for issues, pull requests, comments, and docs.

## Dependencies

Use unmodified upstream dependencies by default. Keep ordinary release pins,
lockfiles, checksums and standard packaging. Do not add checked-in vendor
packages, dependency forks, package-manager overrides, source patches or
install-time source rewriting. Prefer supported upstream releases and keep
Comail integration in adapters. Bulwark, Habitat and Push Relay are the retained
application-fork exceptions; their other dependencies still follow this rule.
New exceptions need maintainer approval. Preserve features and security
checks while removing the remaining exceptions through reviewed changes.
