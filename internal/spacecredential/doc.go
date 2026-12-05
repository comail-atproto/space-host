// Package spacecredential implements Comail's fail-closed mailbox and
// experimental calendar profiles of the pinned Spaces alpha credential flow.
//
// The mailbox profile is narrower than the general protocol:
// its authority PDS is also the sole record-repository host, and the
// space must use a memberspace policy without allowedApps. NewCalendar has a
// separate exact repository DID and origin, freshly resolved before acquisition,
// for cross-PDS calendar reads. NewCalendarAuthority is a separate inventory-only
// lane at the freshly resolved authority; neither calendar lane permits blobs
// or owner membership-list operations. All profiles reject #allowList client
// attestations.
//
// Credential parsing also requires the exact canonical shape emitted by the
// October alpha: no extension claims, a nonempty jti, no aud, a cnf.kid bound
// to the fresh P-256 did:key, and a lifetime no longer than one hour. These are
// Comail safety invariants, not claims about the upstream verifier's minimums.
// The stock SDK verifies credentials against the authority’s #atproto key.
package spacecredential
