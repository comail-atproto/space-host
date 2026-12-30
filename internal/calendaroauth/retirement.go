package calendaroauth

import (
	"context"
	"encoding/json"
	"sort"
	"time"
)

func cleanupPrefix(profile Profile) string {
	metadata := profile.Manager.ClientMetadata()
	identity, _ := json.Marshal([]string{profile.ID, profile.DID, profile.Origin, metadata.ClientID, metadata.Scope})
	return "calendar-oauth-cleanup/" + hash(string(identity)) + "/"
}

// sharedCleanupPrefix leaves out the client's metadata, which is the same for all
// members and can grow.
func sharedCleanupPrefix(profile Profile) string {
	identity, _ := json.Marshal([]string{profile.ID, profile.DID, profile.Origin, "shared"})
	return "calendar-oauth-cleanup/" + hash(string(identity)) + "/"
}

// RetireExpiredFlows claims at most eight expired owner or renewal flows per
// request. Durable handles survive revocation failure and late token exchange.
func (b *Browser) RetireExpiredFlows(ctx context.Context) error {
	if !b.commitMu.TryLock() {
		return nil
	}
	defer b.commitMu.Unlock()
	store, ok := b.config.Store.(interface {
		ListRecords(context.Context, string) (map[string][]byte, error)
	})
	if !ok {
		return ErrUnavailable
	}
	type candidate struct {
		profile Profile
		state   string
		shared  bool
	}
	flows := make(map[string]candidate)
	var names []string
	for _, name := range calendarProfileNames {
		profile, manager := b.profile(name)
		if profile.ID == "" || manager == nil {
			continue
		}
		for _, shared := range []bool{false, true} {
			prefix := b.cleanupPrefix(profile.Profile, shared)
			records, err := store.ListRecords(ctx, prefix)
			if err != nil {
				return ErrUnavailable
			}
			for name, encoded := range records {
				state := string(encoded)
				if !validOAuthState(state) || name != prefix+hash(state) {
					return ErrUnavailable
				}
				flows[name] = candidate{profile: profile.Profile, state: state, shared: shared}
				names = append(names, name)
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	sort.Strings(names)
	count := min(8, len(names))
	start := b.cleanupNext % len(names)
	b.cleanupNext = (start + count) % len(names)
	failed := false
	for offset := 0; offset < count; offset++ {
		candidate := flows[names[(start+offset)%len(names)]]
		name := b.recordPrefix("flow") + hash(candidate.state)
		encoded, err := b.config.Store.GetRecord(ctx, name)
		var flow flowRecord
		if err != nil || decodeCanonical(encoded, &flow) != nil || !validFlowRecord(flow) || flow.State != candidate.state || flow.shared() != candidate.shared {
			failed = true
			continue
		}
		profile, _ := b.profile(flow.Profile)
		if profile.ID != candidate.profile.ID || flow.shared() && flow.ProfileID != profile.ID || (flow.Profile == "member-calendar" && flow.MemberMode != "reauthorize") {
			failed = true
			continue
		}
		if flow.Status == "complete" || (flow.Status != "expired" && flow.Expires.After(b.now().UTC())) {
			continue
		}
		if flow.Status != "expired" {
			flow.Status = "expired"
			next, _ := json.Marshal(flow)
			changed, err := b.config.Store.CompareAndSwapRecord(ctx, name, encoded, next, time.Time{})
			if err != nil || !changed {
				failed = true
				continue
			}
		}
		if err := b.retireUnpromoted(ctx, candidate.profile, candidate.profile.Manager, flow.sessionID()); err != nil {
			failed = true
		}
	}
	if failed {
		return ErrUnavailable
	}
	return nil
}
