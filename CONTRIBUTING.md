# Contributing to Comail Space Host

Start with the [broker overview](README.md) and the [testing guide](docs/testing.md).
For a behavior change, write a failing test that shows what the caller should
see. Make it pass, then run the checks for the packages you changed.

## Issues, security and AI

Search the existing issues first. If you need a new one, describe the problem,
how to reproduce it, and the expected result. Report vulnerabilities privately
through [SECURITY.md](SECURITY.md).

[AI-assisted contributions are welcome](AI_POLICY.md). Contributors are
responsible for correctness, attribution, licenses, and the right to submit
their work. Model attribution is optional.

## Code and comments

Follow the existing code. Use comments for contracts and constraints a reader
cannot infer, such as why a retry must return the original receipt. Keep session
notes, tracker IDs, and descriptions of the editing process out of source files.
Change generated or vendored code through its source or dependency pin.
Before review, remove temporary diagnostics and unused code. Check callers
before removing a compatibility path or a rollout flag. Preserve licenses,
directives, diagnostics used in production, and security checks.

## Local checks

From the repository root, install and build the pinned Spaces SDK before
checking the Go packages:

```sh
npm --prefix internal/spacesdk ci
npm --prefix internal/spacesdk run build
go test ./...
go vet ./...
go build ./cmd/...
```

See [testing](docs/testing.md) for race checks, fixtures, and optional calendar
interoperation checks.

## Pull requests

Branch from current `main` and link the owning issue in your PR. Sign each
commit, including merges that bring your branch up to date. For a locally
signed branch, use `git merge -S origin/main`. Before requesting review,
check that GitHub marks every commit **Verified**. PR checks start automatically.
Merge requires passing checks and an approving review.

Use the three sections in the PR template:

- **What & why** describes what changes for the caller and why.
- **Test evidence** names the checks you ran, what passed, and any gaps.
- **Deployment impact** explains what ships and any action the operator must take.

For visual changes, attach before and after screenshots or recordings using
synthetic data. Keep the PR in draft until the attachments are available.
Review media belongs on the PR. Product assets and lasting documentation images
belong in the repository.

For changes to backend releases, infrastructure, schemas, persistent state,
credentials, or API compatibility, include the rollback steps, recovery checks,
and any effect a revert cannot undo. For a simple frontend release, identify
the previous version to redeploy.

Keep each service compatible with the current and previous versions of its
peers and host configuration. Introduce the new behavior alongside the old,
switch over when both sides support it, then remove the old path. If deploy
order is unavoidable, explain why. Use a GitHub stack for dependent PRs in this
repository. List dependencies on other repositories in the PR body.

## Dependency updates

Follow the [dependency update guide](docs/dependency-updates.md).

By contributing, you agree to license your contributions under AGPL-3.0-or-later.
