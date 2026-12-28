package repository

import (
	"errors"
	"strings"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/mailbox"
)

var (
	ErrUnauthorized = errors.New("repository: unauthorized")
	ErrNotFound     = errors.New("repository: not found")
	ErrExists       = errors.New("repository: already exists")
	ErrConflict     = errors.New("repository: compare-and-swap conflict")
	ErrRevoked      = errors.New("repository: authorization revoked")
	ErrUnsupported  = errors.New("repository: capability unsupported")
	ErrTarget       = errors.New("repository: target binding mismatch")
)

// TargetMismatchError is ErrTarget with a fixed name for the check that failed.
// The reason is a short constant; it never carries DIDs, URLs, keys or upstream text.
type TargetMismatchError struct{ reason string }

func TargetMismatch(reason string) error { return &TargetMismatchError{reason: reason} }

func (e *TargetMismatchError) Error() string  { return ErrTarget.Error() }
func (e *TargetMismatchError) Unwrap() error  { return ErrTarget }
func (e *TargetMismatchError) Reason() string { return e.reason }

type Target struct {
	ProviderOrigin string `json:"providerOrigin"`
	SpaceURI       string `json:"spaceUri"`
	RepoDID        string `json:"repoDid"`
	Epoch          string `json:"epoch"`
}

func (t Target) ValidateFor(recipientDID string) error {
	if t.ProviderOrigin == "" || t.SpaceURI == "" || t.RepoDID == "" || t.Epoch == "" {
		return ErrTarget
	}
	if recipientDID != "" && t.RepoDID != recipientDID {
		return ErrTarget
	}
	if _, err := syntax.ParseDID(t.RepoDID); err != nil || !strings.HasPrefix(t.SpaceURI, "at://") {
		return ErrTarget
	}
	spaceAuthority, path, found := strings.Cut(strings.TrimPrefix(t.SpaceURI, "at://"), "/")
	if _, err := syntax.ParseDID(spaceAuthority); !found || err != nil {
		return ErrTarget
	}
	segments := strings.Split(path, "/")
	if len(segments) != 3 || segments[0] != "space" {
		return ErrTarget
	}
	spaceType, spaceKey := segments[1], segments[2]
	if _, err := syntax.ParseNSID(spaceType); err != nil || spaceType != mailbox.MailboxSpaceType {
		return ErrTarget
	}
	if _, err := syntax.ParseRecordKey(spaceKey); err != nil || strings.ContainsAny(path, "?# \t\r\n") {
		return ErrTarget
	}
	return nil
}

// RecordURI constructs the exact official permissioned-repo record address.
// The space authority is in SpaceURI; the distinct record-author repository
// DID is the first path segment after the space prefix.
func RecordURI(target Target, collection, rkey string) (string, error) {
	if err := target.ValidateFor(target.RepoDID); err != nil {
		return "", ErrTarget
	}
	if _, err := syntax.ParseNSID(collection); err != nil {
		return "", ErrTarget
	}
	if _, err := syntax.ParseRecordKey(rkey); err != nil {
		return "", ErrTarget
	}
	return target.SpaceURI + "/" + target.RepoDID + "/" + collection + "/" + rkey, nil
}
