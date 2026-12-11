# Warm broker restarts

The broker can keep verified snapshot and inventory summary entries in RAM
across graceful restarts. Set `COMAIL_WARM_CACHE_SOCKET` to its private Unix
socket path. For two release slots, also set `COMAIL_WARM_CACHE_PEER` to the
other slot's socket. Both slots must run as the same dedicated user.

Before serving HTTP, the broker consumes its named systemd file descriptor,
then tries the live peer. The peer's fresh export takes precedence over the
slot's older shutdown store. Missing or incompatible stores, and any warm
cache setup failure, start cold; the broker still starts.
During shutdown, the broker exports after HTTP requests drain. This does not
save cache changes after SIGKILL, a crash, or host reboot.

The transfer has a version and SHA-256 checksum. Only verified entries are
exported. Restored entries are hints and cannot be exported again until used
after the usual current signed commit and message fingerprint checks. Changed
or unverifiable commits cannot serve old snapshots. On import, every snapshot
record is checked against its CID, and the record set is checked against the
repository hash that the next signed commit must match. Snapshots that cannot
be checked this way, such as group mailbox views, are not transferred.
Inventory summaries are gated by the exact blob fingerprint and message
version, but their parsed fields come from the trusted broker peer.

Each cache gets a 24 MiB serialized budget, with recent entries first. The
whole descriptor is limited to 64 MiB. Existing in-process cache bounds still
apply. Large or less recent mailboxes can start cold.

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
Raising these limits does not raise the 24 MiB restart transfer budget. Restored
snapshots still require the usual fresh signed commit check before use.

Systemd must allow one stored descriptor with `FileDescriptorStoreMax=1`,
`FileDescriptorStorePreserve=restart`, and `NotifyAccess=main`. The broker
uses the documented [FDSTORE](https://www.freedesktop.org/software/systemd/man/latest/sd_notify.html)
and [LISTEN_FDS](https://www.freedesktop.org/software/systemd/man/latest/sd_listen_fds.html)
protocol without a new dependency.
Both notifications and peer transfer require `AF_UNIX`.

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
