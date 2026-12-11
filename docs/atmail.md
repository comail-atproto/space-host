# Atmail Inbox API

Atmail is off when the `atmail` configuration block is absent. To enable it,
use the admitted account directory and Inbox login, and add:

```json
{
  "atmail": {
    "enabled": true,
    "perAccount": true,
    "inboxIssuer": "https://inbox.example",
    "inboxAssertionPublicKeyFile": "/run/credentials/atmail-assertion.pub"
  }
}
```

The assertion key needs its own absolute path. The API uses the Inbox vault;
it has no fixed account mode or separate OAuth browser flow.

All routes are POST requests under `/atmail/api/v1/`, with JSON bodies.
Inbox signs the same claims as the Files API, with audience
`comail-space-host-atmail`, subject and owner set to the admitted member DID,
and the request method, target and body digest bound to the request.
The internal Space URI is `at://{did}/space/network.atmail.mailbox/atmail`.
The epoch is `spaces-alpha-20261124-atmail-mailbox-v1`. The profile is the
base64url SHA-256 digest of `atmail-account-v1\0{spaceUri}\0owner-data`,
without padding.

- `provision`, with `{}`, ensures the owner-readable, public-write mailbox
  and its version 1 public declaration. It returns `spaceUri`.
- `send` takes the body below. It returns `messageId` and `results`, each with
  `did` and `status`: `published`, `no_declaration`, `unsupported` or `failed`.
  A confirmed publication also includes `uri` and `cid`.
- `sync`, with `{}`, returns `deliveries`, `invalid`, `unsupported` and
  `unavailable`. It validates records but does not retain mail or fetch blobs.

```json
{
  "recipients": ["did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"],
  "subject": "Hello",
  "markdown": "Message text",
  "idempotencyKey": "caller-generated-send-key",
  "createdAt": "2026-12-09T12:00:00Z",
  "extensions": {"custom": {"enabled": true}}
}
```

`recipients` contains 1–100 distinct DIDs, all placed in To. Resolve handles
before calling. `extensions` is optional. Integers that the pinned JSON parser
would round are rejected. Keep the complete request, including
`createdAt`, unchanged across retries. The broker derives one message ID from
the member and key, and a record key for each recipient. It stores no send plan.
A reused key with changed content cannot replace an existing delivery.

Retain confirmed results across retries; a later collision does not undo them.
Stop retrying after all recipients are confirmed, or after delivery cleanup.
The broker refreshes discovery on each request and does not pin a mailbox
across requests. A create collision returns `failed`: the
create-only grant cannot read the existing delivery to confirm its contents.
`failed` can therefore mean an uncertain publication, not confirmed rejection.

Ordinary Inbox consent does not include Atmail. The runtime accepts a combined
Inbox grant with exactly the three additional scopes from
`oauthclient.AtmailScopes(did, "atmail")[1:]`. A missing grant returns HTTP 409
with `{"error":"authorization_required"}`. Obtaining that extra consent remains
an Inbox integration requirement; these routes do not start consent or change
the ordinary OAuth scope request or client metadata.
