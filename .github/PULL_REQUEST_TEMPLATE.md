<!-- Follow CONTRIBUTING.md and AI_POLICY.md. AI disclosure is not required.
Keep answers brief. Only What & why, Test evidence, and Deployment impact are
required. Other sections are optional; omit unused headings. -->

## What & why

<!-- Describe the concrete problem and result. Link the GitHub issue
or explain why it is unnecessary. Put merge blockers and prerequisites here.
For dependent PRs, use gh stack submit/link and verify live REST stack metadata.
List cross-repository dependencies separately. -->

## Test evidence

<!-- Summarize tests and results, with any material gap. Link or collapse long
logs. Identify the tested revision; do not claim current CI from an old run.
For visual changes, embed native GitHub screenshot/video attachments using
synthetic data. Capture under ignored review-evidence/; never commit review
media. Keep the PR draft if required attachments are unavailable. Infrastructure
evidence must not contain credentials, decrypted secrets, state files, or
sensitive saved plans. -->

## Deployment impact

<!-- Name the owning release workflow, affected services, migrations, and
verification. Confirm the change is safe to deploy in any order: new behavior
ships beside the old (expand/contract), and each service keeps working with the
previous release of everything it talks to. Explain any order that cannot be
avoided.
Include rollback steps and recovery checks for infrastructure or backend
releases, or changes to persistent state, schemas, credentials, or API
compatibility. Explain any effects a code revert cannot undo. For a simple
frontend release, name the normal previous-version redeploy path.
For docs/tooling-only changes write none. -->
