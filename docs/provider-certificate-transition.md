# Changing a provider certificate

Ordinary admission keeps the account, Space, OAuth paths and certificate
immutable. The offline transition command is a separate operator action. It
changes only certificate digests for one exact provider identity. It does not
replace the registry or change OAuth grants.

## Prepare the plan

The private JSON plan names `direction` (`forward` or `rollback`), `origin`,
`previousEvidenceFile`, `previousCertificateSha256`, `nextEvidenceFile` and
`nextCertificateSha256`. Report bytes must match both pins. The next report must
pass the current runtime evidence loader as `nextEvidenceFile` in either direction. The plan and both evidence files need distinct absolute paths. The reports must describe the
same provider, transport, schema and passing checks. Only the
application-validation digest may differ. Use the prior report to identify the
previous certificate identity. Rollback swaps the direction without swapping the plan's report fields.

## Check the plan

`--certificate-transition-check PLAN` validates only the private plan and reports.
It opens no broker config, vault or database. Success writes one JSON object with
`version: 1`, `readOnly: true`, `changedAdmissions: 0`, `direction`, `providerId`,
`origin`, `epoch`, `authorityGeneration`, `fromCertificateSha256` and
`toCertificateSha256`. Rollback swaps from and to. A consumer must require a
successful exit and match the complete tuple and pins to its own private plan.
Unknown fields and trailing JSON are rejected.

## Apply through the broker rollout

The mutating `--certificate-transition PLAN` also requires `vaultFile`,
`vaultKeyFile` and `brokerConfigFile`. The target broker must pin the destination
certificate. All configured seeds must already exist and match the proposed
post-transition authority. The command checks and updates all matching admission
rows and their provider certificate in one SQLite transaction. If a check fails,
the certificate updates are rolled back. Repeating a completed transition leaves
the certificates as they are.

Keep `services.comail-spaces-broker.certificateTransition` null unless a reviewed
CI rollout requires this operation. When set, the NixOS unit copies a private
plan and runs the pinned transition-capable package in `ExecStartPre`, before
the selected broker starts. The helper package is independent of the selected
app release. A SQLite-capable helper can migrate a legacy vault on open, even
if the certificate transition later fails. Use that helper only with a broker
that supports the SQLite format. Stop every broker slot before running the
mutating command.

## Coordinate Inbox and rollback

Inbox bindings can pin the same certificate. Delivery needs the reviewed Inbox
operation as well as the broker transition. Test recovery for both stores in CI.
A rollback must restore the stored certificate digest as well as the application
version. Reversing the certificate transition within the same vault format
preserves accounts admitted after the forward transition.

To roll back to a broker that needs the legacy format, disable the SQLite-capable
helper and follow the [vault rollback procedure](vault-storage.md). If the
restored vault needs a certificate transition, use a helper that supports the
legacy format and the selected broker's certificate pins.

The transition grants no provider, mailbox or schema-migration authority.
