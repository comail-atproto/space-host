# AT Protocol OAuth compatibility

Comail follows the [AT Protocol OAuth spec](https://atproto.com/specs/oauth), including the corrections in [atproto-website #791](https://github.com/bluesky-social/atproto-website/pull/791), revision `076c9556d8baa0b758997053348c1de18c9c92ce`. These OAuth changes preserve the separately recorded Spaces alpha pin.

## Nonce challenges

Token responses use `scope`, and client metadata uses `jwks_uri` or inline `jwks`. A server can return an explicit `use_dpop_nonce` challenge with any HTTP 4xx
status. For that challenge, validate the nonce and retry within the client’s
limit with a fresh proof. Other 4xx responses keep their normal behavior. Protected resource metadata follows RFC 9728; PAR follows RFC 9126.

## OAuth adapter

Relay, Inbox, and Space Host pin Indigo `26e3a651d39a`. Its OAuth client recognizes HTTP 400 nonce challenges at authorization endpoints and HTTP 401 at resource endpoints. Each application owns a small `internal/oauthcompat` transport adapter because the application modules are deployed independently.

The adapter maps only explicit nonce challenges on DPoP requests to the statuses Indigo recognizes. It validates the nonce header, bounds inspection of authorization error bodies, and leaves the underlying TLS, origin, and redirect controls in place. Indigo still owns retries and proof generation. Repeated nonce challenges produce a retry error, rather than returning an adapted 401 response to resource callers. Both adapted HTTP status fields stay consistent. Space Host's own request and token-refresh paths handle 4xx challenges directly.

## Check an Indigo update

Before changing the Indigo pin, run `TestIndigoRetriesNonceChallengesAcrossClientErrors` and `TestTransportPreservesUnrelatedResponses` in each application. Space Host also tests its owned paths with `TestSessionDoerRetriesNonceChallengesAcrossClientErrors`. These are local synthetic checks; live PDS qualification and deployment require separate evidence.
