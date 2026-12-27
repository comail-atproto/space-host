package calendaroauth

import (
	"context"
	"time"
)

// TicketOwner routes an encrypted, unexpired ticket to its account runtime.
// The browser handler consumes it and checks the same owner before OAuth starts.
func TicketOwner(ctx context.Context, store Store, kind, ticket string, now time.Time) (string, error) {
	if store == nil || (kind != "calendar" && kind != "contacts" && kind != "files" && kind != KindDropbat) || !validSecret(ticket) {
		return "", ErrUnavailable
	}
	encoded, err := store.GetRecord(ctx, kind+"-oauth-ticket/"+hash(ticket))
	var record ticketRecord
	if err != nil || decodeCanonical(encoded, &record) != nil || !validTicketRecord(record) || record.OwnerDID == "" || !record.Expires.After(now) {
		return "", ErrUnavailable
	}
	return record.OwnerDID, nil
}
