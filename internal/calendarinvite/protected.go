package calendarinvite

import (
	"bytes"
	"context"
	"encoding/json"
)

type issuedOffer struct {
	coordinator *Coordinator
	token       string
}

func (c *Coordinator) issuedOffers(ctx context.Context) (map[string]issuedOffer, []string, error) {
	store, ok := c.store.(interface {
		ListRecords(context.Context, string) (map[string][]byte, error)
	})
	if !ok {
		return nil, nil, ErrUnavailable
	}
	records, err := store.ListRecords(ctx, "calendar-issued/")
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	offers := make(map[string]issuedOffer)
	names := make([]string, 0, len(records))
	for name, encoded := range records {
		var issued issuedRecord
		if len(encoded) > 4096 || json.Unmarshal(encoded, &issued) != nil || issued.Version != 1 {
			return nil, nil, ErrInvalid
		}
		canonical, _ := json.Marshal(issued)
		if !bytes.Equal(encoded, canonical) {
			return nil, nil, ErrInvalid
		}
		if issued.Config.SpaceURI != c.config.SpaceURI || issued.Config.MemberDID != c.config.MemberDID || issued.Config.MemberOrigin != c.config.MemberOrigin || issued.Config.AllowHTTP != c.config.AllowHTTP || issued.ClientID != c.oauth.ClientMetadata().ClientID {
			continue
		}
		bound, err := newCoordinator(issued.Config, c.store, c.oauth)
		if err != nil {
			return nil, nil, err
		}
		bound.now = c.now
		expectedName, err := bound.issueName()
		if err != nil || name != expectedName || !secretMatches(issued.Token) {
			return nil, nil, ErrInvalid
		}
		offers[name] = issuedOffer{coordinator: bound, token: issued.Token}
		names = append(names, name)
	}
	return offers, names, nil
}

// ProtectedSessionStates preserves accepted grants across incomplete browser
// checkpoints and changes to an offer's policy, role or expiry.
func (c *Coordinator) ProtectedSessionStates(ctx context.Context) (map[string]bool, error) {
	offers, _, err := c.issuedOffers(ctx)
	if err != nil {
		return nil, err
	}
	protected := make(map[string]bool)
	for _, offer := range offers {
		_, _, record, err := offer.coordinator.load(ctx, offer.token)
		if err != nil {
			return nil, err
		}
		if record.Status != "accepted" {
			continue
		}
		for _, state := range append([]string{record.State, acceptedAuthState(record)}, record.RetainedAuth...) {
			protected[state] = true
		}
	}
	return protected, nil
}
