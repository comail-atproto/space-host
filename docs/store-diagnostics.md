# Diagnose a failed mailbox save

An authenticated `/v3/messages/store` request saves canonical message bytes and
mailbox state, reads them back, and validates the returned receipt. A failed
backend operation and an invalid receipt both retain HTTP 502 `StoreFailed`.
Look for `mailbox store` alongside the `authority request failed` warning.
The store event shows the save phase and uses fixed error codes.

## Identify the failed phase

`stage` is `prepare`, `upload`, `save`, `readback` or `receipt_verification`.
`backend` means the engine did not report a more specific phase. `category` uses
the existing fixed error classifications; a typed timeout can report `timeout`.
An invalid receipt reports `invalid_response`. `cause_stage` retains only known
read stages such as `credential`, `transport` and `response_verification`;
`unknown` means no recognized lower-layer stage survived. `upstream_status` is a numeric
HTTP status only when retained by a typed provider error; zero means unknown.
No raw error, provider response, target, address, identifier, credential or mail
enters this event.

## Check whether this request attempted a write

`commit_outcome` describes the message-record commit in this call:

- `not_attempted`: the engine has not called the message-record batch create.
  Folder writes or a blob upload may already have occurred. A previous call
  may have saved this message; this does not prove it is absent from the PDS.
- `unknown`: a commit was attempted, a read-back or receipt check failed, or
  the engine did not expose the phase. A timeout is not proof of an unsaved
  message, and this event does not authorize another write.
- `verified`: an otherwise successful request recovered from a read retry and
  passed the receipt checks. This does not prove that Inbox or SMTP received
  the response or that a later mailbox operation succeeded.

## Read retry counts and duration

`read_attempts` and `read_retries` count only existing snapshot-reader attempts,
including preparation and read-back. They do not count writes, caller retries,
SDK-internal attempts or every inspection read. The last retried read's fixed
classification and known HTTP status are retained in `retry_category` and
`retry_upstream_status`. Normal successes and client errors stay quiet;
a recovered read retry adds an informational event with `stage=complete`.
Snapshot read retries repeat reads only.

Elapsed `duration_ms` covers the backend call and receipt checks, with a ceiling
of 300,000 ms; that value means at least five minutes. Read counters have a
65,535 ceiling. Correlate fixed fields and bounded UTC service-log windows.
These diagnostics do not identify members or establish an SMTP delivery result.
