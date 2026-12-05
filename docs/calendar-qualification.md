# Calendar qualification

Public CI checks the broker and SDK without access to another repository.
The [calendar model tests](../fixtures/calendar-spaces/README.md) cover synthetic
state reduction and public-event copies without a provider or browser.

Cross-service browser and reference-PDS qualification is maintained separately.
The public Go tests cover protocol boundaries with synthetic identities and
transports. Those tests do not establish production readiness or prove that a
hosted provider supports every mailbox and groupware operation.
