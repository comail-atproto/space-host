# AT Protocol OAuth compatibility

Comail follows the [AT Protocol OAuth spec](https://atproto.com/specs/oauth), including the corrections in [atproto-website #791](https://github.com/bluesky-social/atproto-website/pull/791), revision `076c9556d8baa0b758997053348c1de18c9c92ce`. These OAuth changes preserve the separately recorded Spaces alpha pin.

## Nonce challenges

Token responses use `scope`, and client metadata uses `jwks_uri` or inline `jwks`. A server can return an explicit `use_dpop_nonce` challenge with any HTTP 4xx
status. For that challenge, validate the nonce and retry within the client’s
limit with a fresh proof. Other 4xx responses keep their normal behavior. Protected resource metadata follows RFC 9728; PAR follows RFC 9126.

## OAuth adapter

Relay, Inbox, and Space Host pin Indigo `26e3a651d39a`. Its OAuth client recognizes HTTP 400 nonce challenges at authorization endpoints and HTTP 401 at resource endpoints. Each application owns a small `internal/oauthcompat` transport adapter because the application modules are deployed independently.

The adapter maps only explicit nonce challenges on DPoP requests to the statuses Indigo recognizes. It validates the nonce header, bounds inspection of authorization error bodies, and leaves the underlying TLS, origin, and redirect controls in place. Indigo still owns retries and proof generation. Repeated nonce challenges produce a retry error, rather than returning an adapted 401 response to resource callers. Both adapted HTTP status fields stay consistent. Space Host's own request and token-refresh paths handle 4xx challenges directly.

## Granted permissions

Every PDS writes a granted Space permission in its own way. The reference PDS writes the member's DID as the authority. rsky, which Blacksky uses, turns a permission set into Space scopes and leaves out every default, so the member's own authority is missing. Space Host reads both, and `self`, as the member who signed in. It then compares what the grant allows, not how it is written, and refuses a grant for more or less than it asked for. `TestEveryCompiledPermissionSetSignsIn` checks the published permission sets in the rsky form. A refused grant is logged as `grant_mismatch` with `space_forms`, which has fixed words and counts only.

## A Space that does not exist yet

PDSs answer a lookup of a missing Space with `SpaceNotFound` (HTTP 400 or 404, even if a 404 reply omits a DPoP nonce) and answer creating an existing Space with `SpaceAlreadyExists` (HTTP 400 or 409); bare HTTP 404 and 409 replies are still rejected. rsky, which Blacksky uses, answers with HTTP 500 for an account from before Spaces: it adds the tables for Spaces to such an account only when it first writes to it. The `rsky-older-accounts` kind of the [PDS tests](pds-tests.md) shows this. Space Host now tries to create the Space after either answer, and then checks its policy and members. Creation never changes a Space that exists. When the PDS is broken, that check fails too, so sign-in still stops. The log then shows `step=get upstream_status=500`, which means that the lookup after creation failed.

## Check an Indigo update

Before changing the Indigo pin, run `TestIndigoRetriesNonceChallengesAcrossClientErrors` and `TestTransportPreservesUnrelatedResponses` in each application. Space Host also tests its owned paths with `TestSessionDoerRetriesNonceChallengesAcrossClientErrors`. These are local synthetic checks; live PDS qualification and deployment require separate evidence.
