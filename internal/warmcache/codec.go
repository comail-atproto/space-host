// Package warmcache transfers bounded cache hints through private RAM only.
package warmcache

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"time"
)

// MaxBytes bounds a stored or transferred handover, which is compressed.
const MaxBytes = 512 << 20

// MaxPlainBytes bounds any decoded payload, compressed or not. Half of it is
// the most one cache's budget can be set to: enough for the list summaries a
// broker holds for 1,000 open tabs (about 800 MB in a load test), which a new
// broker otherwise downloads again.
const MaxPlainBytes = 2 << 30

// Default budgets for each cache's hints before compression. List summaries
// compress about 4 to 7 times and snapshots about 3 times, so both fit
// MaxBytes together. Summaries matter most: without them a new broker
// downloads every listed message again.
const (
	DefaultSnapshotBytes = 48 << 20
	DefaultSummaryBytes  = 128 << 20
)

const MaxHintAge = 24 * time.Hour

// Sections use the plain format. A handover is compressed (version 3); a
// handover from a broker before this format (version 2) still imports.
const (
	formatVersion           = 2
	compressedFormatVersion = 3
)

var ErrInvalid = errors.New("invalid warm cache")

// SnapshotBytes and SummaryBytes read each budget from the environment.
func SnapshotBytes() int { return budget("COMAIL_WARM_CACHE_SNAPSHOT_BYTES", DefaultSnapshotBytes) }
func SummaryBytes() int  { return budget("COMAIL_WARM_CACHE_SUMMARY_BYTES", DefaultSummaryBytes) }

func budget(name string, fallback int) int {
	value, err := strconv.Atoi(os.Getenv(name))
	if err != nil || value < 0 {
		return fallback
	}
	return min(value, MaxPlainBytes/2)
}

// HintExpired rejects missing or future timestamps as well as old hints.
// Restoring or exporting a hint must never renew its verification time.
func HintExpired(lastVerified time.Time) bool {
	now := time.Now()
	return lastVerified.IsZero() || lastVerified.After(now) || now.Sub(lastVerified) >= MaxHintAge
}

type envelope struct {
	Version  int             `json:"version"`
	Checksum string          `json:"checksum"`
	Data     json.RawMessage `json:"data,omitempty"`
	Deflated []byte          `json:"deflated,omitempty"`
}

// Encode wraps one section's JSON with its checksum.
func Encode(data []byte) ([]byte, error) {
	if len(data) > MaxPlainBytes || !json.Valid(data) {
		return nil, ErrInvalid
	}
	sum := sha256.Sum256(data)
	return json.Marshal(envelope{Version: formatVersion, Checksum: hex.EncodeToString(sum[:]), Data: data})
}

// EncodeCompressed wraps a whole handover, compressed, within MaxBytes.
func EncodeCompressed(data []byte) ([]byte, error) {
	if !json.Valid(data) {
		return nil, ErrInvalid
	}
	c := NewCompressed()
	if _, err := c.Write(data); err != nil {
		return nil, err
	}
	return c.Bytes()
}

// Decode opens either format and checks the checksum of the plain data.
func Decode(data []byte) ([]byte, error) {
	if len(data) > MaxPlainBytes+4096 {
		return nil, ErrInvalid
	}
	var stored envelope
	if json.Unmarshal(data, &stored) != nil {
		return nil, ErrInvalid
	}
	plain := []byte(stored.Data)
	switch {
	case stored.Version == formatVersion && stored.Deflated == nil:
	case stored.Version == compressedFormatVersion && stored.Data == nil && len(data) <= MaxBytes:
		reader := flate.NewReader(bytes.NewReader(stored.Deflated))
		defer reader.Close()
		var err error
		plain, err = io.ReadAll(io.LimitReader(reader, MaxPlainBytes+1))
		if err != nil || len(plain) > MaxPlainBytes {
			return nil, ErrInvalid
		}
	default:
		return nil, ErrInvalid
	}
	sum := sha256.Sum256(plain)
	if stored.Checksum != hex.EncodeToString(sum[:]) {
		return nil, ErrInvalid
	}
	return plain, nil
}
