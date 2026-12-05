package spacecredential

import (
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"net/http"
	"net/url"
	"strconv"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/repository"
)

func NewContactsPersonal(config CalendarConfig) (*Exchanger, error) {
	if _, err := syntax.ParseDID(config.RepoDID); err != nil || config.RepoSigningKeys == nil {
		return nil, repository.ErrTarget
	}
	x, err := newExchanger(config.Config, contacts.SpaceType)
	if err != nil {
		return nil, err
	}
	owner, err := contacts.ParseSpaceURI(config.SpaceURI)
	if err != nil || owner != config.RepoDID || x.origin == "" {
		return nil, repository.ErrTarget
	}
	client, origin, err := oauthclient.NewPinnedHTTPClientWithResolver(config.RepoOrigin, config.AllowHTTP, config.Resolver)
	if err != nil || origin != x.origin {
		return nil, repository.ErrTarget
	}
	x.repoDID, x.repoOrigin, x.repoClient, x.repoKeys = config.RepoDID, origin, client, config.RepoSigningKeys
	return x, nil
}

func (c *Credential) personalContactsAudience(request *http.Request, endpoint string) (string, error) {
	actor, err := contacts.ParseSpaceURI(c.spaceURI)
	query, queryErr := url.ParseQuery(request.URL.RawQuery)
	if err != nil || queryErr != nil || actor != c.repoDID || request.Method != http.MethodGet || request.Body != nil && request.Body != http.NoBody || len(query["space"]) != 1 || query.Get("space") != spaceuri.Wire(c.spaceURI) || len(query["repo"]) != 1 || query.Get("repo") != actor {
		return "", repository.ErrTarget
	}
	switch endpoint {
	case "com.atproto.space.listRecords", "com.atproto.space.getRecord":
		if len(query["collection"]) != 1 || !contacts.AllowedCollection(query.Get("collection")) {
			return "", repository.ErrTarget
		}
		if endpoint == "com.atproto.space.getRecord" {
			if len(query["rkey"]) != 1 || query.Get("rkey") == "*" {
				return "", repository.ErrTarget
			}
			if _, err := syntax.ParseRecordKey(query.Get("rkey")); err != nil {
				return "", repository.ErrTarget
			}
		}
	case "com.atproto.space.getRepo", "com.atproto.space.getLatestCommit":
	default:
		return "", repository.ErrTarget
	}
	for name, values := range query {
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
