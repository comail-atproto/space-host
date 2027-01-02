# Member settings

Webmail can keep a member's settings in a private Space on their own PDS. The
settings are then the same on every device and move with the account.

The broker has these routes when it serves Files for each account (`files` with
`perAccount`). There is no setting for them here. Inbox decides which members can
use them, with its `pds_settings` feature flag. It is off by default.

## Where the settings are

| Part | Value |
| --- | --- |
| Space | `email.atmos.settings`, key `self`, only for the member |
| Records | `email.atmos.settingsDocument`, one for each document below |
| Content | `json`, one JSON object as text, and `updatedAt` |

| Key | What it holds |
| --- | --- |
| `webmail` | The settings of webmail |
| `tasks` | The task list in Calendar |
| `notifications` | The devices that hear about new mail while webmail is closed |
| `shares` | Who may open which of the member's files and address books |
| `shared-with-me` | Who shares something with this member |
| `calendar-import` | A calendar import that is not done yet. Webmail deletes it at the end |

Each save replaces the record, so no history builds up. Nothing goes into the
public repository. The member's PDS operator can read the record, as with mail.

A PDS takes a record of at most about 1 MB. A larger one gets `too_large`.

## Permission

It is an optional part of the Inbox sign-in. Inbox sends `"settings": true` when it
starts a login. Space Host then also asks for this permission set:

```text
include:email.atmos.permissionSettings
```

The set is a public record. Its title and detail are the words on the consent
screen. A PDS answers with the exact grant:

```text
space:email.atmos.settings?authority=<did>&skey=self&collection=email.atmos.settingsDocument&action=read_self&action=create&action=update&action=delete&manage=create
```

- If the PDS refuses the set, cannot find it or takes more than 6 seconds, sign-in
  goes on without it.
- If the PDS gives another settings grant than this one, Space Host does not use it.
  So change the set only together with Space Host, or members lose access to their
  settings until then. Their mail is not affected.
- Each sign-in asks for it again while the flag is on. With the flag off, a new
  sign-in does not have it.
- With the grant, Space Host sends only requests for these records.

An older Space Host refuses a sign-in that holds this grant. So before you go back to
a release without it, turn `pds_settings` off. Members who allowed it must sign in
again. The records stay on their PDSs.

## Routes

All routes are `POST` below `/files/api/v1/settings/`, with a signed request from
Inbox (audience `comail-space-host-settings`, epoch `settings-v1`).

| Route | Body | Answer |
| --- | --- | --- |
| `read` | `{}` | `settings` and `revision`, both empty if nothing is saved |
| `save` | `settings`, and the `revision` that was read | the new `revision` |
| `delete` | `{}` | `deleted` |

These routes are for the `webmail` document. For another one, its key goes before
the route, as in `tasks/read`. An older Space Host answers `404 not_found` for it.

`save` answers `conflict` if the record is not the `revision` that the caller read.
The caller then reads again, merges and saves again. Spaces cannot make this check
yet, so Space Host reads the record right before it writes and does one save at a
time for each member. `authorization_required` means that the sign-in has no settings
permission.

## Moving to another PDS

The [transfer tool](mailbox-operations.md#copy-private-data-before-moving-a-pds-account)
does not copy this Space. Webmail keeps an encrypted copy of the settings and saves
them again after the member signs in with the new PDS.
