# Contributing to Comail Space Host

Start with [README.md](README.md) and [docs/testing.md](docs/testing.md). Write a failing test before changing behavior, make it pass, and run the checks for touched packages.

## Local checks

Build the pinned Spaces SDK before running Go checks:

```sh
npm --prefix internal/spacesdk ci
npm --prefix internal/spacesdk run build
go test ./...
go vet ./...
go build ./cmd/...
```

## Code and comments

Explain non-obvious contracts and constraints in comments (for example, why a retry returns the original receipt); keep session notes, tracker IDs, and edit narration out of source files. Update generated or vendored code through its source or dependency pin. Remove debug leftovers and unused code before review while preserving licenses, compiler directives, production diagnostics, and security boundaries.

## Pull requests, issues, and security

Search existing issues before opening a new one, and report vulnerabilities privately via [SECURITY.md](SECURITY.md). [AI-assisted contributions are welcome](AI_POLICY.md) without model attribution; contributors own correctness and licensing.

Branch from `main`, link the owning issue (or `No-Issue: <reason>`), and sign every commit (including `git merge -S origin/main`) so GitHub marks it Verified. Merging requires passing checks and an approving review.

Include `What & why`, `Test evidence`, and `Deployment impact` from the PR template. For backend, schema, persistent-state, credential, or API changes, state rollback steps, recovery checks, and any effect a revert cannot undo. Keep services compatible with current and previous peer and host versions (expand/contract), use GitHub stacks (`gh stack`) for dependent PRs, and attach synthetic visual captures directly to the PR rather than committing them.

See [docs/dependency-updates.md](docs/dependency-updates.md) for dependency updates. By contributing, you license your contributions under `AGPL-3.0-or-later`.
