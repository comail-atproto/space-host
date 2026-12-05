package oauthclient

import "github.com/bluesky-social/indigo/atproto/auth/oauth"

// CalendarConfig separates the authorizing member's DID/PDS from the calendar
// authority. The owner grant is available only when these DIDs are equal.
type CalendarConfig struct {
	Config
	AuthorityDID string
}

// NewCalendar requests and validates one exact calendar grant throughout
// callback, resume, and refresh. It has no mailbox compatibility or setup lane.
func NewCalendar(cfg CalendarConfig, store oauth.ClientAuthStore) (*Manager, error) {
	if _, _, err := parseSteadyTarget(cfg.AuthorityDID, cfg.SpaceKey); err != nil {
		return nil, err
	}
	return newManagerForAuthority(cfg.Config, store, grantCalendar, cfg.AuthorityDID)
}
