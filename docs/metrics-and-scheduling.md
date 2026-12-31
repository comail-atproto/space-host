# Metrics and worker scheduling

`GET /metrics` runs on the loopback listener with fixed labels and must stay
private behind reverse proxies. No request, credential, or response content is
retained by these metrics.

## Worker scheduling and SDK isolates

Interactive requests run ahead of background work using `X-Comail-Work-Class`
(`interactive`, `background`, or `delivery`). Background and delivery requests
together use at most one quarter of workers (minimum one).

- Interactive SDK calls wait up to 1 s before returning HTTP `503` with
  `Retry-After` (`1` or `2` s).
- Background calls wait up to 250 ms before returning HTTP `503` with
  `Retry-After` (`1` or `2` s).
- Inbound delivery has no queue wait budget; callers must reconcile writes
  before retrying.

Calls within one member store or read lease share a Node isolate, while unleased
calls run in a fresh isolate. Set `COMAIL_SPACES_ISOLATE_TUNING=off` to disable
compiled code caching and compact elliptic-curve tables.

## Loopback metrics

Key broker capacity and scheduling gauges and histograms:

- `comail_space_host_admitted_accounts_limit` — count from which new people
  wait (see [vault storage](vault-storage.md))
- `comail_space_host_deferred_accounts` — saved accounts that startup left out
  because they could not be prepared; the broker tries them again every 5
  minutes, and each sign-in of such a member tries at once
- `comail_space_host_http_requests_in_flight`
- `comail_space_host_sdk_workers_busy` and
  `comail_space_host_sdk_workers_limit`
- `comail_space_host_sdk_queue_wait_seconds`
- `comail_space_host_sdk_shed_total`

## Outbound request metrics

`comail_space_host_outbound_requests_total{route,status}` counts pinned HTTP
attempts, including OAuth and DID-directory traffic, with no host, DID, or
member labels:

- **Routes**: `credential_exchange` (delegation and authorization), `head_read`,
  `repository_export` (including repository operations), `blob_read`, `write`,
  `did_resolution`, and `other`.
- **Statuses**: `2xx`, `429`, `other_4xx`, `5xx`, `transport_error`, and
  `other` (including redirects).

Retries made by callers count again; internal HTTP replays add a
`transport_error` attempt for the preceding send with no usable response.
Transport failures can occur before a request reaches the server; response-body
failures after headers retain the HTTP status.

### Five-minute PDS origin tracking

`comail_space_host_pds_busiest_origin_requests_5m` reports the most attempts to
one configured or discovered PDS origin in the rolling five-minute window,
including requests still in flight. `comail_space_host_pds_origins_5m` counts
contacted PDS origins. Requests to a separate DID directory or OAuth issuer
appear in the totals but do not count as PDS traffic.

The window retains the boundary second, so it can overcount by less than one
second. Process restarts reset all measurements; allow five minutes before
treating a new process's window as complete.

Tracking retains at most 1,024 destination hashes for the process lifetime
(about 2.5 MiB of request buckets). Excess destinations share one overflow
bucket. When `comail_space_host_outbound_overflow_requests_5m` is positive, treat
the busiest-origin gauge as an upper bound and the origins gauge as tracked
origins plus one overflow bucket rather than an exact distinct count.

The request path updates atomics; origin binding happens at client construction
and window sums happen during scrapes.

### Scaling estimates

For `M` admitted members with busiest-origin count `B`, estimate
`B * N / M` requests per five minutes at `N` members, assuming the same
activity, mailbox mix, and concentration of members by PDS origin. Compare that
estimate with the provider's confirmed limit, allowing headroom for other traffic
from the same IP. Do not divide by the number of origins, because they can carry
very different loads. When multiple broker processes share an outbound IP, sum
their busiest-origin gauges for a conservative bound; their origin counts cannot
be added to find a distinct total.
