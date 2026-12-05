package calendarstate

import (
	"time"

	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

// EventMetadata is derived only from validated owner revisions. Empty dates
// mean the legacy source did not record a creation or update time.
type EventMetadata struct {
	CreatedAt string
	UpdatedAt string
	Sequence  uint64
}

func (s *State) EventMetadata() EventMetadata {
	if !s.valid() {
		return EventMetadata{}
	}
	result := EventMetadata{
		CreatedAt: stringValue(s.revisions[0]["committedAt"]),
		UpdatedAt: stringValue(s.revisions[0]["committedAt"]),
	}
	for i := 1; i < len(s.revisions); i++ {
		if !same(s.revisions[i-1]["event"], s.revisions[i]["event"]) {
			result.Sequence++
			result.UpdatedAt = stringValue(s.revisions[i]["committedAt"])
		}
	}
	return result
}

// InitializeAt binds the owner's commit time into the root revision identity.
func InitializeAt(target officialspaces.Target, owner, requestID string, input map[string]any, now time.Time) ([]officialspaces.Create, error) {
	stamp, valid := commitTimestamp(now)
	if !valid {
		return nil, ErrInvalid
	}
	return initialize(target, owner, requestID, input, stamp, false)
}

// InitializeLinkedAt is the privileged creation path for a public event that
// the caller already verified against its organizer repository.
func InitializeLinkedAt(target officialspaces.Target, owner, requestID string, input map[string]any, now time.Time) ([]officialspaces.Create, error) {
	stamp, valid := commitTimestamp(now)
	if !valid {
		return nil, ErrInvalid
	}
	return initialize(target, owner, requestID, input, stamp, true)
}

// AcceptAt retains the timestamp and bytes of an already accepted proposal.
func AcceptAt(state *State, source *officialspaces.SourceAuthenticatedRepository, rkey string, now time.Time) (officialspaces.Create, error) {
	stamp, valid := commitTimestamp(now)
	if !valid {
		return officialspaces.Create{}, ErrInvalid
	}
	return acceptSource(state, source, rkey, stamp)
}

func commitTimestamp(now time.Time) (string, bool) {
	now = now.UTC()
	if now.IsZero() || now.Year() < 1 || now.Year() > 9999 {
		return "", false
	}
	return now.Format(time.RFC3339), true
}

func validCommitTimestamp(stamp string) bool {
	now, err := time.Parse(time.RFC3339, stamp)
	return err == nil && len(stamp) == 20 && now.Year() >= 1 && now.Format(time.RFC3339) == stamp && stamp[19] == 'Z'
}
