package mailboxstate

import "sync/atomic"

// sealChecks counts full mailbox seal hashes. Tests use it to catch a read
// path that hashes the whole mailbox more often than it needs to.
var sealChecks atomic.Uint64

// SealChecks returns how many times a reduced mailbox's seal has been hashed.
func SealChecks() uint64 { return sealChecks.Load() }
