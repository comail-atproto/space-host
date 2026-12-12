# Authority v3 request digests

`email.atmos.messageStateOperation.requestDigest` is the lowercase textual
SHA-256 commitment to the message-state request that produced its paired
revision. It is required on every message-state operation claim. When a send
saves a message and queues delivery together, the creation digest covers
the message and placement. The submission intent has its own request digest.

The encoding below is normative and language-neutral:

- Text is UTF-8 with no Unicode normalization: minimal unsigned LEB128 byte
  length, then the exact bytes.
- A byte string is minimal unsigned LEB128 byte length, then the exact bytes.
- An array is its minimal unsigned LEB128 item count, then each item in order.
- An unsigned integer is minimal unsigned LEB128. Counts must be non-negative.
- A boolean is one byte: `00` for false or `01` for true.
- Hash the complete byte sequence with SHA-256 and encode it as `sha256-`
  followed by 64 lowercase hexadecimal digits.

No field names, separators, JSON encoding, or trailing bytes are included.

## Native message creation capability

Native creation is an optional official-v3 extension. A client that understands
the extension sends `X-Comail-Native-Mail: 1` on `POST /v3/capabilities`. The
server includes `nativeMessageCreate: true` only when the implementation
supports it and the header is present. Without the header, the field is omitted
so strict clients from earlier releases can decode the response. Clients must
treat an absent field as unsupported and leave native creation disabled.
Existing projection clients keep using the legacy placement form. The protocol version and existing capabilities do not change.

When the capability is advertised, a create request may use `mailboxIds` in
place of `folders`. The IDs must be sorted and unique and must name live folders
in the current authenticated snapshot. The native form requires a non-empty
source key and must not also include `folders`.

A native client can send `X-Comail-Store-Readback: 1` to
`POST /v3/messages/store`. If the broker returns `readback`, validate it as
the result of `/v3/messages/read` for the same message. Older brokers and
replayed saves may return only a receipt. In that case read the message
separately. The header does not affect the request digest.

## `comail-authority-v3-create-request-v1`

Begin with the exact ASCII domain bytes `comail-authority-v3-create-request-v1`,
followed by one `00` byte. Append:

1. recipient DID (text)
2. placement source key (text)
3. selected mailbox IDs (array of text)
4. keywords (array of text)
5. canonical RFC 5322 message (byte string)

The arrays use the exact sorted order sent in the validated request. This
encoding is separate from the legacy store-request domain below, whose folder
source keys and names remain part of its digest.

An exact retry uses the same recipient, source key, bytes, mailbox IDs and
keywords. It matches the stored operation claim without appending a message.
Changing the bytes, mailbox IDs or keywords for the same source identity
produces a conflict. A missing or tombstoned folder also produces a conflict.

The claim records the original write. After confirming the claim, the client
verifies the message's current state. A delete-pending or tombstoned message
produces a conflict. Retrying never edits the message, selects an older
content version or restores a deleted message.

For a combined send, a retry also returns a conflict if the mailbox IDs or
keywords have changed. Check the submission by operation ID to confirm
whether delivery was queued. Leave later mailbox edits in place.

## `comail-authority-v3-store-request-v1`

Begin with the exact ASCII domain bytes
`comail-authority-v3-store-request-v1`, followed by one `00` byte. Append:

1. recipient DID (text)
2. placement source key (text)
3. folders (array), each containing source key, name, and role (three texts)
4. keywords (array of text)
5. canonical RFC 5322 message (byte string)

## `comail-authority-v3-state-mutation-v1`

Begin with the exact ASCII domain bytes
`comail-authority-v3-state-mutation-v1`, followed by one `00` byte. Append:

1. snapshot ID (text)
2. logical message ID (text)
3. original operation ID (text)
4. expected heads (array of text)
5. expected heads digest (text)
6. expected state digest (text)
7. expected height (unsigned integer)
8. expected revision count (unsigned integer)
9. selected version (text)
10. mailbox IDs (array of text)
11. keywords (array of text)
12. delete-pending (boolean)
13. tombstone (boolean)

The operation claim key continues to derive from the original operation ID.
An exact retry therefore reaches the same claim, while any changed request
digest or revision key conflicts with the immutable stored claim.

## An initially deleted IMAP message

IMAP APPEND may set `deletePending: true` in the store request when the
negotiated `nativeIMAPMailbox` capability is present. Omission or `false`
keeps the existing digest unchanged. For `true`, begin with
`comail-authority-v3-deleted-store-request-v1` and one `00` byte, then append
the length-prefixed digest of the same request with `deletePending` false.
The inner digest includes the explicit delivery date when present. Hash these
bytes as usual. The initial message state carries the flag in the same batch
as the message and operation claim.

## An explicit delivery date

IMAP APPEND and COPY can supply the message's original internal date. Requests
without that date keep the existing store or native-create digest unchanged.

For a supplied date, begin with `comail-authority-v3-dated-store-request-v1`
and one `00` byte. Append two length-prefixed UTF-8 strings: the ordinary store
request digest above, calculated without a supplied date, then the date in UTC
RFC 3339 format with fractional seconds only when needed. Hash these bytes as
usual. Equivalent time zones produce the same digest; a changed date cannot
reuse an earlier operation claim.

For ordinary digest
`sha256-1eba972747cc834b07ac9b435e90441f0cb497c18919a065a70c7f9be0c57920`
and date `2020-02-03T04:05:06Z`, the dated digest is
`sha256-0d13c7e792acb637e7c414506d8669f324f4807cb74d5582faed3b9a3dd1ff00`.

## Draft replacement

The `comail-authority-v3-draft-replace-v1\0` domain is followed by the
length-prefixed UTF-8 recipient DID, source key, raw message bytes, and the
UTF-8 string returned by the state mutation request digest above, in that
order. The digest covers the complete mutation and exact message bytes.

For recipient `did:plc:recipient`, source key `native:draft`, raw bytes
`Subject: synthetic\r\n\r\nbody`, and mutation fields snapshot
`sha256-snapshot`, logical ID `sha256-logical`, operation `save`, heads
`[state-one]`, heads digest `sha256-heads`, state digest `sha256-state`,
height and revision count `1`, version `sha256-version`, mailbox IDs
`[folder-one]`, keywords `[$draft]`, and both booleans false, the digest is
`sha256-e7411cfb9d6b2536d4c50d19bb6436f120bce003bf5d1b1c8f2422ff13dd6800`.
