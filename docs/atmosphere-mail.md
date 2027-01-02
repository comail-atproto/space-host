# Atmosphere Mail

A member who joins Atmosphere Mail can get mail from any Atmosphere app at their
handle, and send mail to other people who take it. A member who does not join has
none of this: no public record, no Space, no permission.

It is off. Inbox decides which members can reach these routes. The broker serves
them when it serves Files for each account and has the Inbox application key.

## Names

The schemas are public under `comail.at`. The files in `lexicons/email/atmos` are
copies, and `comail-relay` checks them against the public records.

| Name | What it is |
| --- | --- |
| `email.atmos.incoming` | the Space where other people leave mail for the member. Comail opens the key `primary` |
| `email.atmos.delivery` | one email in that Space, as an RFC 5322 file. The account that wrote the record is the sender |
| `email.atmos.declaration` | the member's public record. Its `mailbox` names the Space |
| `email.atmos.permissionAtmosphereMail` | everything that a member allows when they join |

## Joining and leaving

The member's own server shows one page for everything
(`include:email.atmos.permissionAtmosphereMail`). It uses the same app address as
the Comail sign-in, `/oauth-client-metadata.json`, and returns to
`/account/atmosphere-mail/callback` in Inbox. A Comail sign-in never asks for it.

The permission lasts, because Comail can read the Space only as the member. It has its
own session in the Files vault. The broker accepts exactly what the permission set
allows, in each form that a host writes it.

1. Join: open the Space, write the public record, and keep the permission. When a
   step fails, all of it is undone.
2. Leave: close the Space to new mail, remove the record, and then give the
   permission back. If the record can't be removed, the permission stays, so that
   the next try can still do it. Mail that is already in the Space stays readable
   for the member.

A member who moves to another PDS has to join again.

## Routes

Inbox signs each request for one member, as it does for Files. All routes are `POST`
below `/files/api/v1/atmosphere-mail/`, with the audience
`comail-space-host-atmosphere-mail` and the epoch `atmosphere-mail-v1`.

| Route | Request | Answer |
| --- | --- | --- |
| `status` | `{}` | `{"joined":true}` |
| `start` | `{}` | `{"authorizeUrl":"…"}`, the page to open |
| `finish` | `{"query":"…"}`, the query of the callback | `{"joined":true}` |
| `leave` | `{}` | `{"joined":false}` |
| `senders` | `{"after":"…"}` | up to 100 accounts that changed something, oldest first, and `next` |
| `deliveries` | `{"sender":"did:…","after":"…"}` | up to 100 `key` and `cid` pairs, and `more` |
| `message` | `{"sender":"did:…","key":"…","cid":"…"}` | the email as `message/rfc822` |
| `send` | `{"recipient":"did:…","key":"…","createdAt":"…","message":"base64"}` | `{"sent":true}` |

Problems are `{"error":"…"}`:

- `authorization_required`: the member has to join, or join again
- `sign_in_required`: the normal sign-in has ended. It uploads the email file
- `declined`: the member said no on their server's page
- `no_mailbox`: that account takes no Atmosphere Mail
- `conflict`: another delivery has this key, or the sender replaced or removed the record
- `invalid_delivery`, `too_large`: this delivery can never be read
- `rate_limited`, with `Retry-After`, and `unavailable`: try again later

## Limits

- Anyone can write to an incoming Space, so each call reads a small part of it. One
  full, broken or offline sender does not stop the others. Inbox sets its own limit
  on pages for each sender.
- A PDS does not check records against these schemas. The reader does.
- Comail takes at most 10 MiB for one email. The schema allows 25 MiB.
- `send` can be repeated with the same key, time and content. It stays one delivery.
- `sent` means that the email is in the sender's repository and the recipient had a
  mailbox just before. The recipient's app decides when it looks.

## Apps that use Paul Frazee's proposal

Some apps use the schemas under `network.atmail` that Paul Frazee proposed. A member
who joined Atmosphere Mail can also exchange mail with them. This is a second switch.
Inbox offers it only to the accounts that it names, and it is off for everyone else.
Comail does not publish or change those schemas, and our own names stay as they are.

The member allows it on one page of their server, apart from Atmosphere Mail. There is
no permission set for those names that we could use, so the page lists each permission.
The return page is the same, and the state says which of the two it was: the wrong one
answers `other_flow` and uses nothing up.

- **Mailbox:** if the member's public record names one already, for example from
  another app, Comail reads that one too. It never changes or closes it. Otherwise it
  opens one, with a key that is always the same for the member. Comail closes that one
  when they leave, also if the record names another by then.
- **Public record:** it says version 1, and limits of 10 files and 6 MiB for all of them.
  In the mailbox of another app, Comail leaves out messages over that.
- **Messages:** Inbox gets the message and its files as JSON, and makes the email. Space
  Host checks the envelope, its CID, the sender and the limits first.
- **Answers:** each message that Comail writes also names the email it came from
  (`email.atmos.messageId` in the contents, which other apps keep). So an answer finds
  its way back to that email.

The routes are the same, below `/files/api/v1/atmail/`, with the audience
`comail-space-host-atmail-bridge` and the epoch `atmail-bridge-v1`. Two of them differ:

| Route | Request | Answer |
| --- | --- | --- |
| `message` | `{"sender":"did:…","key":"…","cid":"…"}` | the message, its files in base64 and the earlier messages that came with it |
| `send` | `{"recipient":"did:…","createdAt":"…","letter":{…}}` | `{"sent":true}` |

What this does not do:

- There is no copy of the member's mail in the private store that the proposal
  describes. Other apps would need to change those records safely, and a PDS can't do
  that yet (`swapRecord` for Spaces).
- The proposal has no HTML mail and no mail to normal email addresses.
- The reference SDK of the proposal finds a PDS only if the DID document writes the
  service ID in full. `plc.directory` writes the short form, so that SDK does not find
  accounts with a `did:plc` yet.
