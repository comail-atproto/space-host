# Habitat source fixture

`repo.car`, `latest.json`, and `latest-after.json` were generated with Habitat source base
`d828cb19ea55a007b0053606f09e742a5b433632` and the private mailbox patch
`31bc99a7c4895a236ea2dc48b18e6e2e2c1cdd451b6884b2e3ea249901a4ce18`.

The generator calls Habitat's `spacecommit.Authority.Build`, `LtHash`,
`SerializeRepoCAR`, and generated XRPC response encoder. The three synthetic
records deliberately have different lexical and canonical CBOR map orders.
They test the transport encoding, not mailbox schema validity. The content
recovery suite separately tests the complete mailbox graph and message bytes.
The second latest response contains an independently valid later revision,
so the moving-head test exercises stability after successful authentication.
`checksums.json` records the checked-in artifact hashes.

To regenerate, copy `generate_test.go.txt` to
`internal/spaces/comail_fixture_test.go` in that Habitat source checkout, then
run the command in its first comment. Remove that temporary test afterward.
The source is not vendored and generation is not part of CI. Commit randomness
changes output on regeneration; the fixed private scalar is a disposable test
key, unrelated to any account or live service.

These files are local source interoperability evidence. They do not attest a
live Habitat deployment, OAuth exchange, or hosted mailbox readiness.
