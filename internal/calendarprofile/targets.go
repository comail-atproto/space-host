package calendarprofile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"sort"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendar"
)

const targetsRecord = "calendar-targets/v1"
const maxCalendarTargets = 1024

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
type calendarTargets struct {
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

func readTargets(ctx context.Context, store Store) ([]byte, calendarTargets, error) {
	data, err := store.GetRecord(ctx, targetsRecord)
	if err != nil {
		return nil, calendarTargets{}, err
	}
	var state calendarTargets
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if len(data) > 512*1024 || decoder.Decode(&state) != nil || decoder.Decode(new(any)) != io.EOF || state.Version != 1 || state.Accounts == nil || len(state.Accounts) > maxCalendarTargets {
		return nil, state, ErrInvalid
	}
	last := ""
	for _, a := range state.Accounts {
		if !validCalendarAccount(a.CalendarAccount) || a.DID <= last || a.Namespace != calendar.SpaceType && a.Namespace != calendar.CanonicalSpaceType {
			return nil, state, ErrInvalid
		}
		last = a.DID
	}
	canonical, err := json.Marshal(state)
	if err != nil || !bytes.Equal(canonical, data) {
		return nil, state, ErrInvalid
	}
	return data, state, nil
}

// InitializeTargets records the complete admitted legacy baseline once. Enabling
// permanent names requires this compatibility checkpoint to exist already.
// Repeated initialization never changes an account's established target.
func InitializeTargets(ctx context.Context, store Store, baseline []CalendarAccount, permanent bool) error {
	if store == nil || len(baseline) > maxCalendarTargets {
		return ErrInvalid
	}
	if _, _, err := readTargets(ctx, store); err == nil {
		return nil
	} else if !errors.Is(err, authvault.ErrNotFound) {
		return err
	}
	if permanent {
		return errors.New("calendarprofile: legacy target baseline required before activation")
	}
	state := calendarTargets{Version: 1, Accounts: []calendarTarget{}}
	seen := map[string]bool{}
	for _, a := range baseline {
		if !validCalendarAccount(a) || seen[a.DID] {
			return ErrInvalid
		}
		seen[a.DID] = true
		state.Accounts = append(state.Accounts, calendarTarget{CalendarAccount: a, Namespace: calendar.SpaceType})
	}
	sort.Slice(state.Accounts, func(i, j int) bool { return state.Accounts[i].DID < state.Accounts[j].DID })
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	changed, err := store.CompareAndSwapRecord(ctx, targetsRecord, nil, data, time.Time{})
	if err != nil {
		return err
	}
	if changed {
		return nil
	}
	_, _, err = readTargets(ctx, store)
	return err
}

// ResolveTarget commits an account's first namespace selection before any OAuth or provider write.
// Once recorded for a DID, the origin must match and the namespace stays fixed across refresh, restart, and rollback, even if permanent changes.
func ResolveTarget(ctx context.Context, store Store, account CalendarAccount, permanent bool) (string, error) {
	if store == nil || !validCalendarAccount(account) {
		return "", ErrInvalid
	}
	for attempt := 0; attempt < maxCalendarTargets; attempt++ {
		previous, state, err := readTargets(ctx, store)
		if err != nil {
			return "", err
		}
		for _, a := range state.Accounts {
			if a.DID == account.DID {
				if a.Origin != account.Origin {
					return "", ErrInvalid
				}
				return a.Namespace, nil
			}
		}
		if len(state.Accounts) >= maxCalendarTargets {
			return "", ErrInvalid
		}
		ns := calendar.SpaceType
		if permanent {
			ns = calendar.CanonicalSpaceType
		}
		state.Accounts = append(state.Accounts, calendarTarget{CalendarAccount: account, Namespace: ns})
		sort.Slice(state.Accounts, func(i, j int) bool { return state.Accounts[i].DID < state.Accounts[j].DID })
		next, err := json.Marshal(state)
		if err != nil {
			return "", err
		}
		changed, err := store.CompareAndSwapRecord(ctx, targetsRecord, previous, next, time.Time{})
		if err != nil {
			return "", err
		}
		if changed {
			return ns, nil
		}
	}
	return "", errors.New("calendarprofile: concurrent target selection")
}
