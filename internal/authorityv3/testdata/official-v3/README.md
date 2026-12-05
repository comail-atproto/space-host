# Official v3 authority contract fixture

Space Host owns this synthetic provider response corpus. Inbox consumes an exact
copy to validate its client DTOs, canonical digests and authority binding. The
corpus was qualified with Space Host revision
`c4d82db2199c2248835cb664404eac65c3b5a8da` and Inbox revision
`b125b3e89dfe85e7a7213cb89572f5fb6cba172c`.

- Fixture format: `fixtureVersion: 1`.
- Authority protocol: version 3, generation `official-v3`.
- `vector.json` SHA-256: `2e1f246af7b13a917f521ed943450d07523cd8fa9c1dbdd5abc77522055c40ee`.
- `manifest.json` pins the vector hash, version and response size limit. Both
  owners also pin the manifest hash in their existing golden contract tests.

The producer fixture is `comail-space-host/internal/authorityv3/testdata/official-v3`.
The consumer fixture is `comail-inbox/pkg/inbox/pdmailbox/testdata/official-v3`.
Tests use synthetic DID, mailbox and message data. The provider origin is fixture
input; golden tests must not contact it.

Run each owner's `TestOfficialV3GoldenContract` after a corpus change. Preserve
semantic digest, target and strict decoding assertions. Update the manifest and
its pinned hash deliberately, copy both JSON files byte-for-byte, compare their
SHA-256 hashes, and identify producer and consumer PR prerequisites. A fixture
format version is distinct from the authority protocol version. Unknown protocol
versions and cross-generation targets remain rejection cases in adapter tests.

These tests prove codec and canonicalization compatibility. Provider certification
and live interoperability have separate prerequisites in each owner's testing
guide; a matching fixture does not establish live provider success.
