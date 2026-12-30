package officialspaces

import "sync/atomic"

// sourceSealChecks counts full snapshot seal hashes. Tests use it to catch a
// read path that hashes every record more often than it needs to.
var sourceSealChecks atomic.Uint64

// SourceSealChecks returns how many times a snapshot's seal has been hashed.
func SourceSealChecks() uint64 { return sourceSealChecks.Load() }
