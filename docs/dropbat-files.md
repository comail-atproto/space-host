# dropb.at files

A member can see their own [dropb.at](https://dropb.at) files in Comail Files. If
they allow it, they can also change them there. Both apps then work on the same
records, so each shows what the other changed.

The broker has these routes when it serves Files for each account (`files` with
`perAccount`). There is no setting for them here. Inbox decides which members can
use them, with its `dropbat_files` and `dropbat_changes` feature flags. Both are off
by default.

## What Comail reads

The code follows the published `at.dropb.*` schemas. It does not use dropb.at's
own code or servers.

| Files | Where they are | Permission |
| --- | --- | --- |
| Private | `at.dropb.privateFiles` Space, key `self` | to read, asked separately |
| Public | `at.dropb.file` records in the public repository | none to read |
| Shared by the member | an `at.dropb.sharedFiles` Space for each file | to change, asked separately |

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

## Permissions

The member selects **Connect** in webmail. Their own server then asks for this
grant and nothing else:

```text
atproto
space:at.dropb.privateFiles?authority=<did>&skey=self&collection=at.dropb.file&collection=at.dropb.folder&collection=at.dropb.folderItem&action=read_self
```

Changes need a wider grant. While `dropbat_changes` is on for the member, webmail
asks for it at the first Connect, so that they allow everything once. A member who
connected before gets the question when they select it. If they refuse, the grant
that they have stays:

```text
atproto
space:at.dropb.privateFiles?authority=<did>&skey=self&collection=at.dropb.file&collection=at.dropb.folder&collection=at.dropb.folderItem&action=read_self&action=create&action=update&action=delete&manage=create
space:at.dropb.sharedFiles?authority=<did>&skey=*&collection=at.dropb.file&action=read_self&action=update&manage=delete
repo:at.dropb.file?action=update&action=delete
blob:*/*
```

It has its own session in the Files vault, from the
[shared client](mailbox-operations.md#the-client-address-on-the-permission-screen).
The Comail sign-in does not include it, and other members are not asked for anything. The
broker refuses any other grant. Before it sends a request, it checks that the
request is for the member's own dropb.at records.

`/oauth/dropbat/tickets/`, `/oauth/dropbat/client/` and
`/oauth/dropbat/callback/` must reach the broker from the internet.
Consent returns to the dropb.at folder in Files (`?shared=dropbat%3Aroot`), or to
Files with `?dropbat=failed` if it did not start or did not work. The broker then
logs `dropb.at sign-in failed` with the step and the reason, without links, codes or
accounts.

## Changes

- A change names the record version (`revision`) that the member saw. If the record
  is a newer one, Comail changes nothing and answers `conflict`.
- The public repository makes this check itself. Spaces have no such check yet, so
  Comail reads the record right before it writes. A change that another app makes
  in that short moment can be lost.
- Comail changes only the fields it needs to. It keeps fields that it does not know.
  It does not change a record if a known field has an unknown form.
- New files are private. A member who has no private dropb.at files yet gets the
  Space, with the personal policy, at the first upload.
- dropb.at keeps no older versions. New bytes replace the old ones, and a deleted
  file is gone.
- Only an empty folder can be deleted.
- If a file became private, public or shared after the member saw it, a delete
  answers `conflict`. The file has the same key in each place.
- A shared file is deleted with its Space, if it is the only file there.
- Comail cannot start sharing a file yet. The schemas do not say how the key of a
  shared Space is made from the file's key and the secret.

## API

All routes are `POST` below `/files/api/v1/dropbat/`. Inbox signs each request
for the audience `comail-space-host-dropbat`.

| Route | Body | Result |
| --- | --- | --- |
| `inventory` | `{}` or `{"changes":true}` | all files and folders, and `connected`. With `changes`, also shared files, each `revision`, and if changes are allowed |
| `version` | `{}` or `{"changes":true}` | a value that changes when the files may have changed, without reading them. It does not see new content in a file that is already shared |
| `download` | `{"id":"private:<rkey>"}` | the bytes |
| `authorization` | `{}` or `{"changes":true}` | a one-time sign-in ticket |
| `disconnect` | `{}` | removes the saved session |
| `upload` | `{"key","name","mimeType","parentId"?,"bytes"}` | a new private file |
| `folder` | `{"key","name","parentId"?}` | a new folder |
| `update` | `{"id","revision","name"?,"parentId"?}` | renames or moves. `""` is the top level |
| `replace` | `{"id","revision","mimeType","bytes"}` | new bytes for a file |
| `delete` | `{"id","revision"}` | deletes a file or an empty folder |

`key` is a new TID that the caller makes. The same request with the same key does
not save the file twice.

`disconnect` first asks the member's server to revoke the session. If that fails,
the member can try again. A server with no revocation endpoint is not asked.

An error is `authorization_required`, `not_found`, `too_large`, `rate_limited`,
`read_only`, `conflict`, `not_empty`, `unknown_format`, `invalid_request` or
`files_unavailable`.
