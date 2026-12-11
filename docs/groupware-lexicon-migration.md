# Permanent groupware names

Existing Spaces keep their original namespaces indefinitely. Their signed
records, complete histories, old links, exact grants and OAuth profiles stay
attached to the same Space. New account calendar Spaces use the permanent names
only after the compatibility release and separate activation are verified.
There is no history copy, URI redirect, record rewrite or legacy retirement.

| Retained namespace | Namespace for new Spaces |
| --- | --- |
| `email.atmos.calendarPrototype` | `email.atmos.calendar` |
| `email.atmos.calendarPersonalPrototype` | `email.atmos.calendarPersonal` |

Collection suffixes stay the same. `email.atmos.mailbox` stays unchanged.
Contacts and file implementations remain separate, unactivated features.
Contacts use only `email.atmos.contacts`; files use only
`email.atmos.filePersonal`. Both disposable prototype profiles have been removed.
The Habitat Messages experiment is a separate mail profile.

## Exact profiles

Calendar transport, recovery, membership inspection and OAuth accept both
profiles. Each Space accepts only its own collections and epoch. A grant for
one namespace never authorizes the other. Record keys, content digests, event
UIDs, calendar IDs, private properties and source settings retain their original
Space binding. Recovery does not normalize historical records into another type.

Keep the configured epoch and separate actor profiles for existing fixed calendars. New
permanent shared calendars use `spaces-alpha-20261015-calendar-v1`. Personal properties
use `spaces-alpha-20261015-calendar-personal-v1`. Source preferences use
`spaces-alpha-20261015-calendar-personal-sources-v1`. Changing the epoch of an existing
fixed calendar does not migrate it.

## Account target checkpoint

The encrypted Calendar vault stores one target record per account and a
`calendar-targets/v2` checkpoint. On first use, the broker converts any
`calendar-targets/v1` checkpoint in one transaction and preserves every existing
target. With no prior checkpoint and permanent names disabled, the broker records
the admitted accounts with their legacy targets. Each record contains the
account DID, provider origin and namespace. The mailbox admission registry
remains separate.

The first calendar access for a later account durably selects its namespace
before OAuth or provider writes. Selection uses compare-and-swap; competing
requests cannot replace an established binding. Changing a default, restarting,
retrying or returning to the compatibility release preserves that selection.
A changed provider origin, malformed checkpoint or missing activation baseline
stops calendar access. Calendar failures do not stop mail login.

Inbox discovers the selection with an Ed25519 identity assertion on the fixed
`GET /calendar/api/v1/target` endpoint after authentication and the live Groupware
check. The discovery audience cannot authorize calendar data requests. Inbox
validates the complete returned binding before signing an exact data request.
Old Inbox releases continue serving existing legacy targets. Before activation,
a preceding Host release without discovery receives the legacy fallback.

## Rollout

1. Deploy the compatible Host with `calendar.permanentNames` absent or false.
   Keep the per-account compatibility epoch unchanged. Verify the encrypted
   target checkpoint exists and back up the calendar vault and key together.
2. Deploy compatible Inbox discovery. Qualify both exact reviewed sources and
   both namespaces through the native calendar controller. Retain the currently
   qualified source pins until replacement sources pass review and proof.
3. Publish the exact permanent declarations alongside the old declarations from
   the namespace authority. Verify public readback and provider consent. Never
   replace the old declarations or broaden an existing grant.
4. Enable `services.comail-spaces-broker.calendar.permanentNames = true` in Nix
   through reviewed infrastructure CI/CD. This default-off option requires
   enabled per-account calendars and renders `calendar.permanentNames: true`.
   Activation refuses to initialize a missing compatibility checkpoint. Existing
   accounts retain their checkpointed targets; later account calendars select
   `email.atmos.calendar` and request separate exact consent.
5. Verify synthetic creation, updates, retries, cancellation, source recovery,
   access denials, mail health and restart on the hosted provider before wider
   availability. A reference-PDS proof does not qualify hosted durability.

No new namespace is enabled by the compatibility code alone. Publishing contacts
or file declarations does not activate those features. Contacts and files must use their permanent profiles before activation.

## Rollback and recovery

Disable `calendar.permanentNames` to stop selecting permanent names for later
accounts. Keep the compatible Host and Inbox release floor, the checkpoint,
calendar vaults, keys, declarations and granted profiles. Already selected
permanent Spaces stay on their own histories; they are never pointed back at an
old Space. Both namespace writers and readers remain available for pinned targets.

Restore the checkpoint with the calendar vault and key from backup. Do not
initialize an empty checkpoint over an activated deployment or downgrade below
the compatibility release after permanent selections exist. A missing or
corrupt checkpoint requires recovery, not a guessed namespace. Revoked grants
require fresh consent for the same exact Space.

A future physical move would be separate work. It would require authenticated
latest/CAR/latest evidence from every member repository, retained source
signatures and bytes, complete identity/provenance mappings, separate destination
consent, idempotent checkpoints, a provider-enforced write barrier, independent
destination recovery, authorized old-link resolution and rollback that reconciles
all acknowledged destination edits. The current provider has no such write
barrier; this rollout therefore leaves existing Spaces in place.
