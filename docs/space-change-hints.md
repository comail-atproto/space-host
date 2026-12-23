# Space change hints

Space Host can tell Inbox when a mailbox changes outside Inbox, for example when
a desktop client saves mail straight to the member's PDS. Without this, an open
IMAP session finds the change in 10 to 12 minutes, and a new send request in one
to three hours.

## How it works

1. A private [jetstream-spaces](https://github.com/bluesky-social/jetstream-spaces)
   service runs on the same host. Member PDSes tell it when a mailbox Space changes.
2. Space Host gives the service a list of selected, signed-in personal mailboxes. When the
   service needs to read one, Space Host asks the member's PDS for a single-use
   read delegation for that exact Space and passes it on.
3. Space Host reads the event stream and keeps only the account ID and whether
   the change was a new send request.
4. Inbox waits on `POST /authority/v3/changes` with its authority token, then
   reads the mailbox again through the normal verified routes.

Events are hints. Mail always comes from the PDS, SMTP acceptance does not depend
on the stream, and Inbox keeps its periodic checks.

Calendar, Contacts, Files and group mailboxes are not included. They keep their
current refresh behavior.

## Missed events

Space Host stores no stream cursor. When it connects to the service, it ends every
cursor it gave Inbox. Inbox then asks all open sessions to check their mailbox,
spread over one minute. This covers a restart of any of the three services. A
send request that arrives during an outage waits for the periodic check.

## Access and privacy

- OAuth sessions stay in the vault. The service gets delegations, which it
  exchanges for its own credential. That credential can last up to one hour.
- A mailbox leaves the list when its sign-in record is removed. The service drops
  it at its next list check, one minute apart by default.
- The service stores records on disk, including message IDs, folder names and
  dates, but not message bodies. It keeps them after a mailbox leaves the list.
  Run it with `--relay-only` and delete its data directory at each start.
- The service's private listener has no password on its event stream. Space Host
  accepts only a loopback address for it.

## Settings

| Variable | Value |
| --- | --- |
| `COMAIL_SPACES_SYNC_URL` | Private service address, such as `http://127.0.0.1:3002` |
| `COMAIL_SPACES_SYNC_SECRET_FILE` | Owner-only file with the service's broker secret |
| `COMAIL_SPACES_SYNC_DIDS` | Member DIDs separated by commas, or `*` for every signed-in personal mailbox. If unset, no mailbox is synced. |

Leave the first two unset to turn the feature off. Inbox then gets an error from the route
and tries again every 10 minutes.

The service needs a public HTTPS address on port 443 for
`/xrpc/com.atproto.space.confirmRegistration` and
`/xrpc/com.atproto.space.notifySpaceUpdate`. It also needs a public Jetstream
server and does not finish starting without one.

## Metrics

All names start with `comail_space_host_sync_`.

| Metric | Use |
| --- | --- |
| `connected` | 1 while the event stream is live |
| `mailboxes` | Mailboxes in the last list |
| `authorizations_total{result}` | `lent`, `no_grant`, `not_managed` or `unavailable`. `no_grant` means that a member must sign in; it is not an outage. |
| `events_total`, `last_event_timestamp_seconds` | Mailbox events |
| `resets_total`, `stream_failures_total` | Reconnections and failed sessions |

The change poll stays out of the HTTP request metrics because it waits up to 25
seconds by design.
