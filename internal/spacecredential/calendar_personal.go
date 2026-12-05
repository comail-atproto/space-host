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

func NewCalendarPersonal(config CalendarConfig) (*Exchanger, error) {
	if _, err := calendar.ParsePersonalSpaceURI(config.SpaceURI); err != nil {
		return nil, err
	}
	x, err := newCalendar(config, calendar.Namespace(config.SpaceURI))
	if err == nil {
		x.personalCollection = calendar.PropertiesCollectionFor(config.SpaceURI)
	}
	return x, err
}

func NewCalendarPersonalSources(config CalendarConfig) (*Exchanger, error) {
	if _, err := calendar.ParsePersonalSpaceURI(config.SpaceURI); err != nil {
		return nil, err
	}
	x, err := newCalendar(config, calendar.Namespace(config.SpaceURI))
	if err == nil {
		x.personalCollection = calendar.SourcesCollectionFor(config.SpaceURI)
	}
	return x, err
}

func (c *Credential) personalCalendarAudience(req *http.Request, endpoint string) (string, error) {
	actor, err := calendar.ParsePersonalSpaceURI(c.spaceURI)
	q, qe := url.ParseQuery(req.URL.RawQuery)
	if err != nil || qe != nil || actor != c.repoDID || req.Method != http.MethodGet || req.Body != nil && req.Body != http.NoBody || len(q["space"]) != 1 || q.Get("space") != spaceuri.Wire(c.spaceURI) || len(q["repo"]) != 1 || q.Get("repo") != actor {
		return "", repository.ErrTarget
	}
	switch endpoint {
	case "com.atproto.space.listRecords", "com.atproto.space.getRecord":
		collection := c.personalCollection
		if collection == "" {
			collection = calendar.PropertiesCollectionFor(c.spaceURI)
		}
		if len(q["collection"]) != 1 || q.Get("collection") != collection {
			return "", repository.ErrTarget
		}
		if endpoint == "com.atproto.space.getRecord" {
			if len(q["rkey"]) != 1 || q.Get("rkey") == "*" {
				return "", repository.ErrTarget
			}
			if _, err := syntax.ParseRecordKey(q.Get("rkey")); err != nil {
				return "", repository.ErrTarget
			}
		}
	case "com.atproto.space.getRepo", "com.atproto.space.getLatestCommit":
	default:
		return "", repository.ErrTarget
	}
	for name, values := range q {
		if len(values) != 1 {
			return "", repository.ErrTarget
		}
		switch name {
		case "space", "repo":
		case "collection":
			if endpoint != "com.atproto.space.listRecords" && endpoint != "com.atproto.space.getRecord" {
				return "", repository.ErrTarget
			}
		case "rkey":
			if endpoint != "com.atproto.space.getRecord" {
				return "", repository.ErrTarget
			}
		case "limit":
			n, err := strconv.Atoi(values[0])
			if endpoint != "com.atproto.space.listRecords" || err != nil || n < 1 || n > 1000 || strconv.Itoa(n) != values[0] {
				return "", repository.ErrTarget
			}
		case "cursor":
			if endpoint != "com.atproto.space.listRecords" || len(values[0]) > 2048 {
				return "", repository.ErrTarget
			}
		case "excludeValues":
			if endpoint != "com.atproto.space.getRepo" || values[0] != "false" {
				return "", repository.ErrTarget
			}
		default:
			return "", repository.ErrTarget
		}
	}
	return actor, nil
}
