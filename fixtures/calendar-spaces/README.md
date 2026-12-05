# Calendar model tests

These dependency-free tests cover calendar state reduction, concurrent edits,
source event validation, and private copies of public events with synthetic data.

```sh
npm --prefix fixtures/calendar-spaces test
```

The model is a test fixture, not the broker's runtime implementation. Passing
these tests does not establish provider authorization, browser consent, restart
recovery, or hosted service readiness. Cross-service browser and reference-PDS
qualification is maintained separately from this public source tree.
