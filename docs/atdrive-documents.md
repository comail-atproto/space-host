# AT Drive documents

A member can put a link to one of their own
[AT Drive](https://docs.coffeencode.cc) documents in a mail. Comail only lists the
documents. It does not copy, change or share them.

The broker has these routes when it serves Files for each account (`files` with
`perAccount`). There is no setting for them. Webmail offers them to a member who
added AT Drive to their Apps.

## What Comail reads

The code follows AT Drive's published `cc.coffeencode.*` schemas. It does not use
AT Drive's own code or servers.

| What | Where it is | Permission |
| --- | --- | --- |
| Documents, spreadsheets, presentations and folders | `cc.coffeencode.docs.space` Space, key `self` | to read, asked separately |
| The names of files shared with people | `cc.coffeencode.drive.groupRef` records in the same Space | the same |
| Who can open a document with its link | the public copy in the member's public repository | none to read |

These records are not encrypted. A record also holds the text of the document and
its history. Comail reads past those, and keeps and answers only the title, the
dates, the folder and who can open it. Forms and groups are not listed.

A record with an unknown form stays in the list without a title. Comail lists at
most 5,000 records from each collection and sets `truncated` if there are more. It
also stops after 18 seconds on a slow server, and shows the part that it has.

## Who can open a document

| `access` | Meaning |
| --- | --- |
| `private` | only the member |
| `link` | anyone with the link: there is a public copy with the same key |
| `people` | the people that the member picked. AT Drive moved the document to a Space of its own, `space` of `owner` |

Comail never writes these records. A public copy makes the document public to
everyone, and sharing with people moves it with its history. Both stay in AT Drive.

## Permission

The member selects **Connect** in webmail. Their own server then asks for this
grant and nothing else:

```text
atproto
space:cc.coffeencode.docs.space?authority=<did>&skey=self&collection=cc.coffeencode.docs.document&collection=cc.coffeencode.docs.sheet&collection=cc.coffeencode.drive.deck&collection=cc.coffeencode.docs.folder&collection=cc.coffeencode.drive.groupRef&action=read_self
```

It has its own session in the Files vault, from the
[shared client](mailbox-operations.md#the-client-address-on-the-permission-screen).
The Comail sign-in does not include it, and other members are not asked for
anything. The broker refuses any other grant. Before it sends a request, it checks
that the request only reads the member's own AT Drive list.

`/oauth/atdrive/tickets/`, `/oauth/atdrive/client/` and
`/oauth/atdrive/callback/` must reach the broker from the internet. Consent returns
to Files with `?atdrive=connected`, or with `?atdrive=failed` if it did not start or
did not work. The broker then logs `AT Drive sign-in failed` with the step and the
reason, without links, codes or accounts.

## API

All routes are `POST` below `/files/api/v1/atdrive/`. Inbox signs each request for
the audience `comail-space-host-atdrive`.

| Route | Body | Result |
| --- | --- | --- |
| `documents` | `{}` | all documents and folders, and `connected` |
| `access` | `{"kind","key"}` | who can open one document now |
| `authorization` | `{}` | a one-time sign-in ticket |
| `disconnect` | `{}` | removes the saved session |

`disconnect` first asks the member's server to revoke the session. If that fails,
the member can try again. A server with no revocation endpoint is not asked.

An error is `authorization_required`, `not_found`, `rate_limited`,
`invalid_request` or `documents_unavailable`.
