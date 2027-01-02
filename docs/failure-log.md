# Failure log

Space Host writes one line for each answer that failed. `internal/failurelog`
builds it from a fixed list of fields:

```
comail.failure: v=1 ref=4f1c09aa2b7d4e6f8a90b1c2d3e4f506 app=space-host version=v1.2.3 method=POST route=/calendar/* status=503 code=unavailable reason=pds_unavailable upstream_status=500 ms=412
```

- `ref` is the request's ID. The caller sends it as `X-Request-ID`, and the answer
  carries it back. Space Host makes one when it gets none, and never sends it to a PDS.
- `upstream_status` and `reason` come from the last answer of the PDS during this
  request. Only its status is read, never its text.
- `route`, `code` and `reason` are words from fixed lists. An unknown word is logged
  as `other` or `unknown`.
- The line holds no account, path, query, address, event, file or error text.
- Answers with 401, 404 and 501 leave no line, unless another server's fault is behind
  them. An account that must reconnect leaves none either: the caller logs it.
- A caller that left leaves a line only after five seconds, as `status=499 reason=cancelled`.
