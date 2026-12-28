// Package calendarprofile stores durable references to calendar OAuth sessions.
package calendarprofile

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/securefile"
)

var ErrInvalid = errors.New("calendarprofile: invalid reference")

type Ref struct {
	Version  int      `json:"version"`
	Current  string   `json:"current"`
	Retained []string `json:"retained"`
}

type Store interface {
	GetRecord(context.Context, string) ([]byte, error)
	CompareAndSwapRecord(context.Context, string, []byte, []byte, time.Time) (bool, error)
}

func recordName(profileID string) string { return "calendar-profile/" + profileID }

func Resolve(ctx context.Context, store Store, profileID, fallbackPath string) (string, error) {
	if store == nil || !validProfileID(profileID) {
		return "", ErrInvalid
	}
	ref, err := Read(ctx, store, profileID)
	if err == nil {
		return ref.Current, nil
	}
	if !errors.Is(err, authvault.ErrNotFound) {
		return "", ErrInvalid
	}
	if fallbackPath == "" {
		return "", authvault.ErrNotFound
	}
	data, err := securefile.Read(fallbackPath, 256)
	if err != nil {
		return "", authvault.ErrNotFound
	}
	value := strings.TrimSuffix(string(data), "\n")
	if !validSessionID(value) {
		return "", ErrInvalid
	}
	return value, nil
}

func Read(ctx context.Context, store Store, profileID string) (Ref, error) {
	if store == nil || !validProfileID(profileID) {
		return Ref{}, ErrInvalid
	}
	data, err := store.GetRecord(ctx, recordName(profileID))
	if err != nil {
		return Ref{}, err
	}
	var ref Ref
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&ref) != nil || decoder.Decode(new(any)) != io.EOF || ref.Version != 1 || !validSessionID(ref.Current) || len(ref.Retained) > 32 {
		return Ref{}, ErrInvalid
	}
	encoded, err := json.Marshal(ref)
	if err != nil || !bytes.Equal(data, encoded) {
		return Ref{}, ErrInvalid
	}
	seen := map[string]bool{ref.Current: true}
	for _, id := range ref.Retained {
		if !validSessionID(id) || seen[id] {
			return Ref{}, ErrInvalid
		}
		seen[id] = true
	}
	return ref, nil
}

func Promote(ctx context.Context, store Store, profileID, sessionID string) error {
	if store == nil || !validProfileID(profileID) || !validSessionID(sessionID) {
		return ErrInvalid
	}
	name := recordName(profileID)
	for attempt := 0; attempt < 4; attempt++ {
		old, err := store.GetRecord(ctx, name)
		var ref Ref
		switch {
		case errors.Is(err, authvault.ErrNotFound):
			ref = Ref{Version: 1, Current: sessionID, Retained: []string{}}
		case err != nil:
			return err
		default:
			ref, err = Read(ctx, store, profileID)
			if err != nil {
				return err
			}
			if ref.Current == sessionID {
				return nil
			}
			for _, retained := range ref.Retained {
				if retained == sessionID {
					return nil
				}
			}
			ref.Retained = append(ref.Retained, ref.Current)
			ref.Current = sessionID
		}
		encoded, err := json.Marshal(ref)
		if err != nil || len(encoded) > 8192 || len(ref.Retained) > 32 {
			return ErrInvalid
		}
		changed, err := store.CompareAndSwapRecord(ctx, name, old, encoded, time.Time{})
		if err != nil {
			return err
		}
		if changed {
			return nil
		}
	}
	return errors.New("calendarprofile: concurrent reference update")
}

// Retire confirms remote revocation before each encrypted session is deleted.
// References remain durable checkpoints for retries and interrupted cleanup.
func Retire(ctx context.Context, store Store, profileID string, retire func(context.Context, string) error) error {
	if retire == nil {
		return ErrInvalid
	}
	ref, err := Read(ctx, store, profileID)
	if errors.Is(err, authvault.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	var failures []error
	for _, id := range append([]string{ref.Current}, ref.Retained...) {
		if err := retire(ctx, id); err != nil && !errors.Is(err, authvault.ErrNotFound) {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

// RetireReplaced ends the sessions that a newer sign-in replaced. The current
// session stays. What cannot be ended now stays in the reference for a retry.
func RetireReplaced(ctx context.Context, store Store, profileID string, retire func(context.Context, string) error) error {
	ref, err := Read(ctx, store, profileID)
	if errors.Is(err, authvault.ErrNotFound) || err == nil && len(ref.Retained) == 0 {
		return nil
	}
	if err != nil {
		return err
	}
	old, err := json.Marshal(ref)
	if err != nil {
		return err
	}
	kept := []string{}
	var failures []error
	for _, id := range ref.Retained {
		if err := retire(ctx, id); err != nil && !errors.Is(err, authvault.ErrNotFound) {
			kept, failures = append(kept, id), append(failures, err)
		}
	}
	ref.Retained = kept
	encoded, err := json.Marshal(ref)
	if err != nil {
		return err
	}
	// If a sign-in changed the reference meanwhile, the next call tries again.
	_, err = store.CompareAndSwapRecord(ctx, recordName(profileID), old, encoded, time.Time{})
	return errors.Join(append(failures, err)...)
}

// Forget removes a reference after Retire has deleted all of its sessions. ref
// is what Read returned before that. A reference that a finished sign-in has
// changed since then stays, because it names a new session.
func Forget(ctx context.Context, store interface {
	CompareAndDeleteRecord(context.Context, string, []byte) (bool, error)
}, profileID string, ref Ref) error {
	if store == nil || !validProfileID(profileID) {
		return ErrInvalid
	}
	encoded, err := json.Marshal(ref)
	if err != nil {
		return err
	}
	_, err = store.CompareAndDeleteRecord(ctx, recordName(profileID), encoded)
	return err
}

func validProfileID(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func validSessionID(value string) bool {
	if len(value) < base64.RawURLEncoding.EncodedLen(16) || len(value) > base64.RawURLEncoding.EncodedLen(64) {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(raw) >= 16 && len(raw) <= 64 && base64.RawURLEncoding.EncodeToString(raw) == value
}
