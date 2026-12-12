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
The internal mailbox Space URI is `at://{did}/space/network.atmail.mailbox/atmail`
and the private store Space URI is `at://{did}/space/network.atmail.store/atmail`.
The epoch is `spaces-alpha-20261124-atmail-mailbox-v1`. The profile is the
base64url SHA-256 digest of `atmail-account-v1\0{spaceUri}\0owner-data`,
without padding.

- `provision`, with `{}`, ensures the owner-readable, public-write mailbox
  Space, the owner-only personal store Space, and the version 1 public
  declaration. It returns `spaceUri`, `mailboxSpaceUri`, and `storeSpaceUri`.
- `disable`, with `{}`, updates the mailbox Space policy to block writes
  (`publicWrite: false, publicRead: false`) and deletes the public declaration.
- `discover`, with `{"did": "..."}`, inspects the recipient's live declaration
  and returns `eligible` (with `mailboxSpaceUri` and `limits`),
  `no_declaration`, or `unsupported`. Temporary lookup failures return HTTP 503.
- `send` takes the body below. It returns `messageId`, `envelopeCid`,
  `recordKey`, `sentSaved`, and `results`, each with `did` and `status`:
  `published`, `no_declaration`, `unsupported`, `mailbox_changed`, or `failed`.
  A confirmed publication also includes `mailboxSpaceUri`, `uri`, and `cid`.
  When `pinnedMailboxes` is provided for a recipient, retries first check the
  sender's own repository via `com.atproto.space.getRecord` to reconcile a lost
  response, and refuse to redirect if the recipient's live declaration changed
  or was removed. When `saveSentCopy` is true and every target is published,
  one Sent pair is atomically retained in `network.atmail.store`.
- `sync`, with `{}`, returns `deliveries` (including `envelopeCid` and
  `ancestors`), `invalid`, `unsupported`, and `unavailable` without retaining.
- `import`, with `{}`, runs one import pass: validates incoming deliveries and
  atomically retains each new message (`network.atmail.mail`,
  `network.atmail.state`, and `network.atmail.adapter.retention`) into
  `network.atmail.store`.
- `store/list`, with `{}`, and `store/get`, with `{"recordKey": "..."}`, read
  and validate retained items from `network.atmail.store`.

```json
{
  "to": ["did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"],
  "cc": [],
  "bcc": [],
  "pinnedMailboxes": {
    "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb": "at:space/did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/network.atmail.mailbox/atmail"
  },
  "subject": "Hello",
  "markdown": "Message text",
  "ancestors": [],
  "idempotencyKey": "caller-generated-send-key",
  "createdAt": "2026-12-09T12:00:00Z",
  "extensions": {"custom": {"enabled": true}},
  "saveSentCopy": true
}
```

Keep the complete request, including `createdAt`, unchanged across retries.
The broker derives one message ID from the member and key, and a record key for
each recipient. Bcc DIDs never enter the envelope; they are kept only in the
sender's private Sent copy.

Ordinary Inbox consent does not include Atmail. The runtime accepts a combined
Inbox grant with the additional scopes from `oauthclient.AtmailScopes(did, "atmail")[1:]`.
A missing grant returns HTTP 409 with `{"error":"authorization_required"}`.
