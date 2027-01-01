# Contributing to Comail Space Host

Start with [README.md](README.md) and [docs/testing.md](docs/testing.md). Write
a failing test before changing behavior, make it pass, and run the checks for
touched packages.

## Local checks

Build the pinned Spaces SDK before running Go checks:

```sh
npm --prefix internal/spacesdk ci
npm --prefix internal/spacesdk run build
go test ./...
go vet ./...
go build ./cmd/...
```

## Pull requests

- Branch from `main` and sign every commit so GitHub marks it Verified.
- Link the owning issue (or note `No-Issue: <reason>` for small changes) and
  fill out the [PR template](.github/PULL_REQUEST_TEMPLATE.md).
- Ship a test with each new sign-in, connect or callback path, and name the live
  check that uses it after a release on a `Sign-in test:` line in the PR text.
- Keep changes compatible across adjacent releases (expand/contract), use
  `gh stack` for dependent PRs, and attach screenshots directly to the PR
  instead of committing media.
- Merging requires passing CI checks and an approving review.

## Guidelines

- Keep comments focused on non-obvious contracts and constraints; update
  generated or vendored code from its source or dependency pin.
- Follow [docs/dependency-updates.md](docs/dependency-updates.md) for dependency
  bumps.
- Report vulnerabilities privately via [SECURITY.md](SECURITY.md).
- AI-assisted contributions are welcome under [AI_POLICY.md](AI_POLICY.md).
  By contributing, you license your contributions under `AGPL-3.0-or-later`.
