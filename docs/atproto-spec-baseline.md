# AT Protocol spec baseline

Comail follows the stable AT Protocol specifications at [atproto.com/specs](https://atproto.com/specs). The reference revision is [atproto-website `076c9556d8baa0b758997053348c1de18c9c92ce`](https://github.com/bluesky-social/atproto-website/tree/076c9556d8baa0b758997053348c1de18c9c92ce/src/app/%5Blocale%5D/specs), which includes [spec corrections #791](https://github.com/bluesky-social/atproto-website/pull/791). This is a documentation revision; it does not change Lexicon's version `1` or the public repository format's version `3`.

Permissioned Spaces remains an alpha contract. Its client version, source pin, authentication, and repository format are recorded separately in Spaces client compatibility. Stable spec updates do not replace that pin or make the alpha repository format a public version-3 repository.

## Rules for implementations

- **Signatures:** CBOR object signatures on P-256 and secp256k1 use compact 64-byte `R || S` encoding. Signers produce low-S signatures, and verifiers reject high-S signatures. Standard OAuth and service-auth JWT verification permits valid high-S signatures. The pinned Spaces alpha separately requires low-S for its credential tokens and repository context signatures; preserve its contract.
- **Blobs:** the standard blob object permits `size: 0`. A negative size can identify a legacy blob internally; zero cannot. Comail requires a nonempty RFC 5322 message as an application constraint. Generic file or blob code must not inherit that mail constraint. `$bytes` is a JSON encoding for bytes, not the CBOR representation.
- **Record paths:** colon is valid in a record key. Use `syntax.ParseRecordKey` and `syntax.ParseNSID`; do not restrict the complete path to a narrower character set. The public MST can have height zero, and CAR readers must tolerate arbitrary block order and additional blocks.
- **Lexicon evolution:** preserve required fields, field names and types, closed union members, and size/length constraints under an existing NSID. Use a new NSID for a breaking change. Boolean and integer `const`/`default` exclusivity was removed from #791 and remains a separate proposal; do not enforce it as part of this revision.
- **Streams and references:** only subscriptions using sequenced replay need integer `seq` and `cursor` fields. AT URI fragments use JSON Pointer syntax; the restricted Lexicon `at-uri` format still excludes fragments and queries. Permission sets must resolve references under their actual NSID authority. Label headers refer to RFC 9651 and label removal uses negation.

`TestZeroSizeBlobRoundTripsWithoutBecomingLegacy` protects blob encoding, and `TestRecordURIAllowsColonRecordKeys` protects permissioned record addresses. These tests check the existing behavior; this change introduces no runtime migration.
