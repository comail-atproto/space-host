package spacecredential

import (
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"net/http"
	"net/url"
	"strconv"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/repository"
)

// NewCalendarAuthority lends credentials only for writer discovery at the exact
// calendar authority. Repository reads use a separate NewCalendar credential.
func NewCalendarAuthority(config Config) (*Exchanger, error) {
	if _, err := calendar.ParseSpaceURI(config.SpaceURI); err != nil {
		return nil, err
	}
	x, e := newExchanger(config, calendar.Namespace(config.SpaceURI))
	if e != nil {
		return nil, e
	}
	x.authorityOnly = true
	return x, nil
}
func (c *Credential) calendarAuthorityAudience(request *http.Request, endpoint string) (string, error) {
	authority, e := calendar.ParseSpaceURI(c.spaceURI)
	if e != nil {
		return "", repository.ErrTarget
	}
	return c.writerInventoryAudience(request, endpoint, authority)
}

func (c *Credential) writerInventoryAudience(request *http.Request, endpoint, authority string) (string, error) {
	q, qe := url.ParseQuery(request.URL.RawQuery)
	if qe != nil || request.Method != http.MethodGet || endpoint != "com.atproto.space.listWriters" || len(q["space"]) != 1 || q.Get("space") != spaceuri.Wire(c.spaceURI) {
		return "", repository.ErrTarget
	}
	for name, values := range q {
		if len(values) != 1 {
			return "", repository.ErrTarget
		}
		switch name {
		case "space":
		case "limit":
			limit, e := strconv.Atoi(values[0])
			if e != nil || limit < 1 || limit > 100 || strconv.Itoa(limit) != values[0] {
				return "", repository.ErrTarget
			}
		case "cursor":
			if _, e := syntax.ParseTID(values[0]); e != nil {
				return "", repository.ErrTarget
			}
		default:
			return "", repository.ErrTarget
		}
	}
	return authority, nil
}
