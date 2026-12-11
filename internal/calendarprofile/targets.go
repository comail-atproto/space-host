package calendarprofile

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendar"
)

const (
	legacyTargetsRecord = "calendar-targets/v1"
	targetsRecord       = "calendar-targets/v2"
	targetsCheckpoint   = `{"version":2}`
	maxLegacyTargets    = 1024
)

// CalendarAccount pins a calendar selection to the admitted DID and provider.
// This store is separate from mailbox admission and contains no credentials.
type CalendarAccount struct {
	DID    string `json:"did"`
	Origin string `json:"origin"`
}
type calendarTarget struct {
	CalendarAccount
	Namespace string `json:"namespace"`
}
type legacyCalendarTargets struct {
	Version  int              `json:"version"`
	Accounts []calendarTarget `json:"accounts"`
}

func validCalendarAccount(a CalendarAccount) bool {
	did, err := syntax.ParseDID(a.DID)
	if err != nil || did.String() != a.DID {
		return false
	}
	u, err := url.Parse(a.Origin)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Path == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Opaque == ""
}

func decodeTargetRecord(data []byte, target any) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
		return false
	}
	canonical, err := json.Marshal(target)
	return err == nil && bytes.Equal(canonical, data)
}

func decodeLegacyTargets(data []byte) ([]calendarTarget, error) {
	var state legacyCalendarTargets
	if len(data) > 512*1024 || !decodeTargetRecord(data, &state) || state.Version != 1 || state.Accounts == nil || len(state.Accounts) > maxLegacyTargets {
		return nil, ErrInvalid
	}
	last := ""
	for _, a := range state.Accounts {
		if !validCalendarAccount(a.CalendarAccount) || a.DID <= last || a.Namespace != calendar.SpaceType && a.Namespace != calendar.CanonicalSpaceType {
			return nil, ErrInvalid
		}
		last = a.DID
	}
	return state.Accounts, nil
}

func targetRecordName(did string) string {
	digest := sha256.Sum256([]byte(did))
	return "calendar-targets/account/" + hex.EncodeToString(digest[:])
}

func validateTargetsCheckpoint(data []byte) error {
	if string(data) != targetsCheckpoint {
		return ErrInvalid
	}
	return nil
}

// InitializeTargets records the complete admitted legacy baseline once. Enabling
// permanent names requires this compatibility checkpoint to exist already.
// Repeated initialization never changes an account's established target.
func InitializeTargets(ctx context.Context, store *authvault.Store, baseline []CalendarAccount, permanent bool) error {
	if store == nil {
		return ErrInvalid
	}
	if data, err := store.GetRecord(ctx, targetsRecord); err == nil {
		return validateTargetsCheckpoint(data)
	} else if !errors.Is(err, authvault.ErrNotFound) {
		return err
	}
	return store.UpdateRecords(ctx, func(tx *authvault.RecordTransaction) error {
		if data, err := tx.Get(targetsRecord); err == nil {
			return validateTargetsCheckpoint(data)
		} else if !errors.Is(err, authvault.ErrNotFound) {
			return err
		}
		data, err := tx.Get(legacyTargetsRecord)
		var targets []calendarTarget
		switch {
		case err == nil:
			targets, err = decodeLegacyTargets(data)
			if err != nil {
				return err
			}
			if err := tx.Delete(legacyTargetsRecord); err != nil {
				return err
			}
		case !errors.Is(err, authvault.ErrNotFound):
			return err
		case permanent:
			return errors.New("calendarprofile: legacy target baseline required before activation")
		default:
			seen := make(map[string]bool, len(baseline))
			for _, a := range baseline {
				if !validCalendarAccount(a) || seen[a.DID] {
					return ErrInvalid
				}
				seen[a.DID] = true
				targets = append(targets, calendarTarget{CalendarAccount: a, Namespace: calendar.SpaceType})
			}
		}
		for _, target := range targets {
			data, err := json.Marshal(target)
			if err != nil {
				return err
			}
			if err := tx.Set(targetRecordName(target.DID), data); err != nil {
				return err
			}
		}
		return tx.Set(targetsRecord, []byte(targetsCheckpoint))
	})
}

// ResolveTarget commits an account's first namespace selection before any OAuth or provider write.
// Once recorded for a DID, the origin must match and the namespace stays fixed across refresh, restart, and rollback, even if permanent changes.
func ResolveTarget(ctx context.Context, store *authvault.Store, account CalendarAccount, permanent bool) (string, error) {
	if store == nil || !validCalendarAccount(account) {
		return "", ErrInvalid
	}
	name := targetRecordName(account.DID)
	records, err := store.GetRecords(ctx, []string{targetsRecord, name})
	if err != nil {
		return "", err
	}
	if records[targetsRecord] == nil {
		return "", authvault.ErrNotFound
	}
	if err := validateTargetsCheckpoint(records[targetsRecord]); err != nil {
		return "", err
	}
	data := records[name]
	if data == nil {
		ns := calendar.SpaceType
		if permanent {
			ns = calendar.CanonicalSpaceType
		}
		next, err := json.Marshal(calendarTarget{CalendarAccount: account, Namespace: ns})
		if err != nil {
			return "", err
		}
		changed, err := store.CompareAndSwapRecord(ctx, name, nil, next, time.Time{})
		if err != nil {
			return "", err
		}
		if changed {
			return ns, nil
		}
		data, err = store.GetRecord(ctx, name)
		if err != nil {
			return "", err
		}
	}
	var target calendarTarget
	if !decodeTargetRecord(data, &target) || target.CalendarAccount != account || target.Namespace != calendar.SpaceType && target.Namespace != calendar.CanonicalSpaceType {
		return "", ErrInvalid
	}
	return target.Namespace, nil
}
