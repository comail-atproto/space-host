# Warm broker restarts

The broker can keep verified snapshot and inventory summary entries in RAM
across restarts, including process crashes. Set `COMAIL_WARM_CACHE_SOCKET` to
its private Unix socket path. For two release slots, also set
`COMAIL_WARM_CACHE_PEER` to the other slot's socket. Both slots must run as
the same dedicated user.

Before serving HTTP, the broker reads and closes its inherited systemd file
descriptor, then tries the live peer. Systemd keeps its copy until the next
save replaces it. The broker imports exactly one copy: the peer's fresh export
when it carries any hints, otherwise the slot's own stored copy. The two are
not merged. Missing or incompatible stores, and any warm
cache setup failure, start cold; the broker still starts.
While running, the broker saves hints in the background every five minutes,
with waits jittered between 90% and 100% of that interval or shortened to meet
the 30-minute refresh deadline. Set
`COMAIL_WARM_CACHE_INTERVAL` to a positive Go duration such as `30s` or `5m`
to change it. Unset or invalid values use five minutes. Identical encoded
exports skip the store write only while the last successful send is less than
30 minutes old. Unchanged copies are sent again after 30 minutes because
systemd can reject a queued descriptor without reporting an error. Export or
save failures are logged without cache contents and retried at the next
interval; they do not stop the broker. After a failed save, the next export is saved even if it matches the last successful copy.
Snapshot references are copied under the cache lock; validation and JSON
encoding run after releasing it. Peer and periodic exports run one at a time.
During shutdown, the broker stops periodic saves and exports after HTTP
requests drain. A crash can lose changes since the last save. A host reboot
clears the RAM store.

The transfer has a version and SHA-256 checksum. Exports include restored hints
within the same budgets. Each hint carries its last verification time; import
and export drop hints that have not been verified for 24 hours. Restoring or
exporting a hint does not renew that time. Current signed-commit and message
checks renew it when a request reuses a hint. Missing or future timestamps are
dropped. Format version 2 rejects older stores entirely, so upgrades start cold
once instead of carrying hints with an unknown age.
They remain hints and require the usual current signed commit and message
fingerprint checks before use. An entry whose own data fails a check, or whose
first signed-head check fails, is dropped and so leaves later exports. A read that
only finds the head has moved keeps the snapshot of the older commit; it is still
valid for that commit and stays exportable. Changed or unverifiable commits cannot
serve old snapshots.
On import, every snapshot record is checked against its CID, and the record set
is checked against the repository hash that the next signed commit must match.
Snapshots that cannot be checked this way, such as group mailbox views, are
not transferred.
Inventory summaries are gated by the exact blob fingerprint and message
version, but their parsed fields come from the trusted broker peer.

Each cache has a budget for its hints before compression, with recent entries
first: `COMAIL_WARM_CACHE_SNAPSHOT_BYTES` (default 48 MiB) and
`COMAIL_WARM_CACHE_SUMMARY_BYTES` (default 128 MiB), each at most 1 GiB. The
compressed descriptor is limited to 512 MiB; a handover over that limit is
dropped whole and the new broker starts cold. In a load test with 10,000 members and 1,000 open
tabs of 200 messages each, a broker held about 800 MB of list summaries. A larger budget costs RAM three times while a switch runs: the
stored copy, the copy in the old broker, and the decoded hints in the new one.
Existing in-process cache bounds still apply. Large or less recent mailboxes
can start cold.

The verified snapshot cache has two independent limits:
`COMAIL_SPACES_SNAPSHOT_CACHE_ENTRIES` (default `1024`) and
`COMAIL_SPACES_SNAPSHOT_CACHE_BYTES` (default `134217728`, or 128 MiB).
Set positive decimal integers in the broker environment and restart to apply
them. Unset, invalid, zero, negative or overflowing values use the default for
that limit. Both live fetches and restored snapshots use these limits and evict
the least recently used entries. A snapshot larger than the byte limit can
serve its current request but is not retained.

The byte limit uses `RetainedBytes`, an estimate that includes record slice and
value capacity and the incremental verification state. Allow memory for Go's
allocator, cache bookkeeping, other broker caches and SDK workers separately.
Raising these limits does not raise the 48 MiB restart transfer budget. Restored
snapshots still require the usual fresh signed commit check before use.

`COMAIL_SPACES_SUMMARY_CACHE_BYTES` bounds verified inventory summaries by
estimated heap bytes (default `268435456`, or 256 MiB). It uses the same positive
decimal format and default-on-invalid behavior as the snapshot limits. Live
summaries and imported hints share this bound. This does not raise the 128 MiB
summary transfer budget or replace current snapshot, blob and message-version
checks. Allow additional memory for active requests, Go's allocator and workers.

Background and delivery work use at most half of each cache (capped at 128 MiB
and 512 entries for snapshots, and 64 MiB for summaries) and never evict open
tabs' entries. When delivery or background work touches an open tab's cached
mailbox, it still reuses and updates that entry without moving it to the
background pool. Warm handovers export open tabs' snapshots first (followed by
background snapshots if room remains), and export only open tabs' list
summaries.

When `GOMEMLIMIT` is unset, `comail-spaces-broker` sets a default Go soft
memory limit from the configured cache budgets plus collector and request
headroom (at least 1 GiB). Set `GOMEMLIMIT` (for example `3GiB`, `8GiB`, or
`off`) to choose another limit.

Systemd must allow one stored descriptor with `FileDescriptorStoreMax=1`,
`FileDescriptorStorePreserve=restart`, and `NotifyAccess=main`. The broker
uses the documented [FDSTORE](https://www.freedesktop.org/software/systemd/man/latest/sd_notify.html)
and [LISTEN_FDS](https://www.freedesktop.org/software/systemd/man/latest/sd_listen_fds.html)
protocol without a new dependency.
Both notifications and peer transfer require `AF_UNIX`.
Each save prepares and seals the replacement before sending separate removal
and addition notifications, in order on the same socket. The store holds at
most one generation. Systemd has no atomic replacement at this limit: a kill
or send failure between removal and addition can leave the store empty. Such
a restart starts cold.

Use an owner-only runtime directory with mode 0700. The socket has mode 0600,
and both ends check the peer UID. Memfds have mode 0000 and seals that prevent
writing, resizing, or removing the seals. The broker disables process dumps
and same-UID process inspection. Root and the dedicated broker UID are trusted;
checksums detect corruption and do not authenticate a hostile broker peer.

Memfds can swap. Disable swap for the services and their persistent parent
slice with `MemorySwapMax=0`, and keep that slice active between restarts.
Set `LimitCORE=0`. The private infrastructure module supplies these settings.
Do not enable this feature without equivalent protection. Cache contents
never go through a pathname or application disk write.

Run the warm-cache tests with `go test ./internal/warmcache` and the snapshot
and inventory warm tests in their owning packages. Linux tests cover sealed
memfds, live peer transfer, FDSTORE notifications, and inherited descriptors.
