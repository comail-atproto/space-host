# Official Spaces hosted epoch semantics

Comail does not treat an upstream Git commit as proof of the code deployed by
the Bluesky Spaces alpha host. The host currently exposes no authenticated
deployment commit or build attestation.

`officialspaces.PinnedCompatibilityBaseCommit` records the reviewed upstream
alpha base (`89deb9faca20e56fa2a262fe9746ed52bc1095ba`). The later mailbox
resolver work (reviewed at patch head `a0b579`) changes what must be deployed,
but neither source reference proves the hosted rollout.

`officialspaces.PinnedEpoch` identifies the observable API and the exact behavior of the
mailbox schema. It is independent of the deployed source revision. Comail accepts hosted
authority evidence only after the destructive synthetic runner verifies the full
contract against the pinned origin. If a provider change breaks any check, certification
fails closed. If the provider offers an authenticated build ID in the future, record it
in a separate evidence field. A source branch cannot identify the running build.

The epoch pins stable snapshot identity v2. Comail derives its CAS identity from
the verified target, commit version, revision and repository data hash. The
October 22 stock SDK verifies commit MACs and the complete STAR stream. The
latest/STAR/latest acquisition remains sealed into the in-memory source
capability. STAR has no separate index root, so its authenticated commit CID
fills both retained diagnostic CID fields. Neither CID is the stable CAS key.
See current client compatibility for the transport
pin. Upgrading transport does not renew a provider certificate.

Application-validation v4 parses JSON token by token before any hosted write
with provider validation disabled. Field names are exact and case-sensitive;
duplicate, unknown, null, or excessively nested values are rejected at every
object depth, including blob references and keyword assignments. The same gate
is repeated on source-authenticated recovery records so a permissive language
decoder cannot reinterpret the stored commitment.

Confidentiality v1 requires separate hosted denials for unauthenticated record,
blob-inventory, known-blob, and repository reads, plus authenticated
unreferenced-blob and wrong-space access. These are certificate checks, not
assumptions inherited from an upstream source revision.
