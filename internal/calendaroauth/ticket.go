package calendaroauth

import (
	"context"
	"time"
)

// TicketOwner routes an encrypted, unexpired ticket to its account runtime.
// The browser handler consumes it and checks the same owner before OAuth starts.
func TicketOwner(ctx context.Context, store Store, kind, ticket string, now time.Time) (string, error) {
	if store == nil || !validKind(kind) || !validSecret(ticket) {
		return "", ErrUnavailable
	}
	encoded, err := store.GetRecord(ctx, kind+"-oauth-ticket/"+hash(ticket))
	var record ticketRecord
	if err != nil || decodeCanonical(encoded, &record) != nil || !validTicketRecord(record) || record.OwnerDID == "" || !record.Expires.After(now) {
		return "", ErrUnavailable
	}
	return record.OwnerDID, nil
}

// FlowOwner routes a callback of the shared client to the account runtime that
// started the flow. The state only selects the account: the browser handler
// checks the owner again, with the cookie, the expiry and the single use.
func FlowOwner(ctx context.Context, store Store, kind, state string) (string, error) {
	if store == nil || !validKind(kind) || !validOAuthState(state) {
		return "", ErrUnavailable
	}
	encoded, err := store.GetRecord(ctx, kind+"-oauth-flow/"+hash(state))
	var record flowRecord
	if err != nil || decodeCanonical(encoded, &record) != nil || !validFlowRecord(record) || !record.shared() || record.State != state {
		return "", ErrUnavailable
	}
	return record.OwnerDID, nil
}

func validKind(kind string) bool {
	return kind == "calendar" || kind == "contacts" || kind == "files" || kind == KindDropbat || kind == KindAtdrive
}
