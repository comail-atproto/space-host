# dropb.at files

A member can see their own [dropb.at](https://dropb.at) files in Comail Files.
Comail only reads them. It cannot add, change, delete or share anything there.

The broker has these routes when it serves Files for each account (`files` with
`perAccount`). There is no setting for them here. Inbox decides which members can
use them, with its `dropbat_files` feature flag. That flag is off by default.

## What Comail reads

The code follows the published `at.dropb.*` schemas. It does not use dropb.at's
own code or servers.

| Files | Where they are | Permission |
| --- | --- | --- |
| Private | `at.dropb.privateFiles` Space, key `self` | read-only, asked separately |
| Public | `at.dropb.file` records in the public repository | none |

Comail lists nothing until the member connects, also no public files. Folders come from `at.dropb.folder` and `at.dropb.folderItem`. Files that other
people share are not read: they are in Spaces with random keys and need another
permission.

The schemas are new and can change. A record that does not match is left out and
counted in `skipped`. A file with an unknown folder shows at the top level.
Comail lists at most 5,000 records from each collection and sets `truncated` if
there are more. It also stops after 18 seconds on a slow server, and shows the part
that it has.

Comail checks the bytes of each download against the CID in the record. A file
can be at most 35 MiB, the limit of Comail Files, and the server must send it
within 20 seconds.

## Permission

The member selects **Connect** in webmail. Their own server then asks for this
grant and nothing else:

```text
atproto
space:at.dropb.privateFiles?authority=<did>&skey=self&collection=at.dropb.file&collection=at.dropb.folder&collection=at.dropb.folderItem&action=read_self
```

It is a separate OAuth client with its own session in the Files vault. The Comail
sign-in does not include it, and other members are not asked for anything. The
broker refuses a grant that is wider, and it can send only `listRecords`,
`getRecord` and `getBlob` requests with it.

`/oauth/dropbat/tickets/`, `/oauth/dropbat/client/` and
`/oauth/dropbat/callback/` must reach the broker from the internet.
Consent returns to Files, with `?dropbat=failed` if it did not work.

## API

All routes are `POST` below `/files/api/v1/dropbat/`. Inbox signs each request
for the audience `comail-space-host-dropbat`.

| Route | Body | Result |
| --- | --- | --- |
| `inventory` | `{}` | all files and folders, and `connected` |
| `download` | `{"id":"private:<rkey>"}` | the bytes |
| `authorization` | `{}` | a one-time sign-in ticket |
| `disconnect` | `{}` | removes the saved session |

`disconnect` first asks the member's server to revoke the session. If that fails,
the member can try again. A server with no revocation endpoint is not asked.

An error is `authorization_required`, `not_found`, `too_large`, `rate_limited` or
`files_unavailable`.
