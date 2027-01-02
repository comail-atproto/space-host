# Tests against every PDS

Members keep their mail on many kinds of PDS. These tests run Comail's own
sign-in code against the real server software of each kind, with a real browser.

| Kind | What it is |
| --- | --- |
| `reference` | The PDS of Bluesky and most self-hosters, newest version. The daily run also tries 0.6.0, the first one with Spaces |
| `reference-older-accounts` | The reference PDS after an upgrade, with accounts from before Spaces |
| `separate-sign-in` | The reference PDS with its sign-in on another server |
| `before-spaces` | Reference 0.5.70, the last one without Spaces |
| `rsky` | The PDS of Blacksky, built from the newest source |
| `rsky-older-accounts` | rsky with accounts from before Spaces, as members of Blacksky can have |
| `cocoon` | cocoon, newest image |
| `tranquil` | Tranquil, newest image. It has no Spaces yet |

## What each test checks

`TestInboxSignIn` and `TestAppSignIn` use Comail's sign-in code:

- Inbox sign-in for Mail, with settings, for all apps, and for all apps with
  settings. Then they make the mailbox and each app's Space, save settings and
  read them back, and sign out. Several sign-ins at once, and a second create,
  must never make another Space.
- Calendar, Contacts and Files sign-in on their own, with the client that Mail uses.

`TestSpaceHost` runs the whole Space Host program with the settings of
production, and takes the place of Inbox and Relay:

- A new member signs in for the first time, for all apps.
- Mail comes in and is read back unchanged. Mail is queued, sent and marked as sent.
- An event, a contact, a file and the settings are saved and read back.
- After a restart, and with an access token that the PDS no longer takes, the
  mailbox still opens. Then the member signs in again, and out.

`TestFiles` saves, renames, moves, replaces and deletes files:

- A sign-in without the upload permission saves in pieces. After the next
  sign-in new files are one blob, and the old file still opens.
- Two files of 35 MiB are saved and opened. A larger one is refused.
- A stranger, another account and a loose blob address get nothing.

`TestImport` saves 900 calendar events in one go, with the write limits of a real
PDS switched on:

- The import stops before the hourly limit and says when it can go on.
- Mail is still saved after that, with the part of the limit that stays free.

In every sign-in the member sees exactly one permission screen. On a PDS without
Spaces, Comail says so before the member goes there.

## Run them

You need Docker, Go and Node 24. A run takes about a minute.

```sh
tests/pds/run.sh reference         # the newest version
tests/pds/run.sh reference 0.6.0   # one version
tests/pds/run.sh rsky              # builds rsky the first time, about 15 minutes
TESTS=TestSpaceHost tests/pds/run.sh cocoon
```

`tests/pds/lab/out` then has the table, a picture of each permission screen, and
the server logs.

`.github/workflows/pds.yml` runs all kinds once a day with the newest versions,
so a new PDS version is tried within a day. It also asks Blacksky, Eurosky,
Northsky, Selfhosted and Tangled which version they run, and tries that one too
when it is not the newest. `tests/pds/jobs.sh` makes this list. Bluesky's own
servers name a commit that is not public, so their version can't be tried.

A failure opens one issue. Pull requests run it only when they change these tests.

## How the lab works

The servers run in a closed Docker network that looks like the internet to them:
public addresses, real names, DNS and HTTPS. So each PDS runs as its makers ship
it, with no test mode, and Comail uses its normal address checks. `world.mjs` is
the DNS and the PLC directory, and publishes the schemas from `lexicons/`, as
comail.at does. All accounts and keys are made up and last for one run.

The older accounts come from `older.mjs`. An older reference PDS makes them in a
folder, and the tested PDS then uses that folder. An account made by the tested
PDS itself is always complete, so it does not show what an upgrade leaves behind.

## Test another program in the lab

Set `APPS_COMMAND` to the command and `APPS_DIR` to its folder, which is then at
`/apps`. It runs in place of these tests, next to a ready `/lab/spaces-broker`.
Inbox's own PDS test does this.

## Add a PDS

Add `tests/pds/lab/kinds/NAME.yaml` with a service named `pds` that answers on
port 3000 as `pds.lab.comail.at`, and add the name to `tests/pds/jobs.sh`. Set
`NO_SPACES` for a PDS that cannot hold a mailbox.
