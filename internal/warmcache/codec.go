// Package warmcache transfers bounded cache hints through private RAM only.
package warmcache

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

const MaxBytes = 64 << 20
const CacheBytes = 24 << 20

// Bump this when either cache's schema or verification rules change.
const formatVersion = 1

var ErrInvalid = errors.New("invalid warm cache")

type envelope struct {
	Version  int             `json:"version"`
	Checksum string          `json:"checksum"`
	Data     json.RawMessage `json:"data"`
}

func Encode(data []byte) ([]byte, error) {
	if len(data) > MaxBytes-1024 || !json.Valid(data) {
		return nil, ErrInvalid
	}
	sum := sha256.Sum256(data)
	encoded, err := json.Marshal(envelope{formatVersion, hex.EncodeToString(sum[:]), data})
	if err != nil || len(encoded) > MaxBytes {
		return nil, ErrInvalid
	}
	return encoded, nil
}

func Decode(data []byte) ([]byte, error) {
	if len(data) > MaxBytes {
		return nil, ErrInvalid
	}
	var stored envelope
	if json.Unmarshal(data, &stored) != nil || stored.Version != formatVersion {
		return nil, ErrInvalid
	}
	sum := sha256.Sum256(stored.Data)
	if stored.Checksum != hex.EncodeToString(sum[:]) {
		return nil, ErrInvalid
	}
	return stored.Data, nil
}
