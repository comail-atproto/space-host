# Tests against every PDS

Members keep their mail on many kinds of PDS. These tests run Comail's own
sign-in code against the real server software of each kind, with a real browser.

| Kind | What it is |
| --- | --- |
| `reference` | The PDS of Bluesky and most self-hosters, newest version. The daily run also tries 0.6.0, the first one with Spaces |
| `separate-sign-in` | The reference PDS with its sign-in on another server |
| `before-spaces` | Reference 0.5.70, the last one without Spaces |
| `rsky` | The PDS of Blacksky, built from the newest source |
| `cocoon` | cocoon, newest image |
| `tranquil` | Tranquil, newest image. It has no Spaces yet |

## What each test checks

- Inbox sign-in for Mail, with settings, for all apps, and for all apps with
  settings. Then it makes the mailbox and each app's Space, saves settings and
  reads them back, and signs out.
- Calendar, Contacts and Files sign-in on their own.
- The member sees exactly one permission screen each time.
- On a PDS without Spaces, Comail says so before the member goes there.

## Run them

You need Docker, Go and Node 24. A run takes about 40 seconds.

```sh
tests/pds/run.sh reference         # the newest version
tests/pds/run.sh reference 0.6.0   # one version
tests/pds/run.sh rsky              # builds rsky the first time, about 15 minutes
```

`tests/pds/lab/out` then has the table, a picture of each permission screen, and
the server logs.

`.github/workflows/pds.yml` runs all kinds once a day with the newest versions,
so a new PDS version is tried within a day. A failure opens one issue. Pull
requests run it only when they change these tests.

## How the lab works

The servers run in a closed Docker network that looks like the internet to them:
public addresses, real names, DNS and HTTPS. So each PDS runs as its makers ship
it, with no test mode, and Comail uses its normal address checks. `world.mjs` is
the DNS and the PLC directory, and publishes the schemas from `lexicons/`, as
comail.at does. All accounts and keys are made up and last for one run.

## Add a PDS

Add `tests/pds/lab/kinds/NAME.yaml` with a service named `pds` that answers on
port 3000 as `pds.lab.comail.at`, and add the name to the workflow. Set
`NO_SPACES` for a PDS that cannot hold a mailbox.
