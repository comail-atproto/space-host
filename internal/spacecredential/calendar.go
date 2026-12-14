package spacecredential

import (
	"context"
	"errors"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"net/http"
	"net/url"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/outboundmetrics"
	"github.com/comail-atproto/space-host/internal/repository"
)

type RepoSigningKeyResolver interface {
	ResolveRepoSource(context.Context, syntax.DID, bool) (string, atcrypto.PublicKey, error)
}

type CalendarConfig struct {
	Config
	RepoDID         string
	RepoOrigin      string
	RepoSigningKeys RepoSigningKeyResolver
}

// NewCalendar exchanges at the exact calendar authority and binds reads to one
// independently resolved repository host. The mailbox constructor remains strict.
func NewCalendar(config CalendarConfig) (*Exchanger, error) {
	if _, err := calendar.ParseSpaceURI(config.SpaceURI); err != nil {
		return nil, err
	}
	return newCalendar(config, calendar.Namespace(config.SpaceURI))
}

func newCalendar(config CalendarConfig, spaceType string) (*Exchanger, error) {
	if _, err := syntax.ParseDID(config.RepoDID); err != nil || config.RepoSigningKeys == nil {
		return nil, repository.ErrTarget
	}
	x, err := newExchanger(config.Config, spaceType)
	if err != nil {
		return nil, err
	}
	client, origin, err := oauthclient.NewPinnedHTTPClientWithResolver(config.RepoOrigin, config.AllowHTTP, config.Resolver)
	if err != nil {
		return nil, err
	}
	if spaceType == calendar.PersonalSpaceType || spaceType == calendar.CanonicalPersonalSpaceType {
		owner, err := calendar.ParsePersonalSpaceURI(config.SpaceURI)
		if err != nil || owner != config.RepoDID || origin != x.origin {
			return nil, repository.ErrTarget
		}
	}
	x.repoDID = config.RepoDID
	outboundmetrics.MarkPDSOrigin(origin)
	x.repoOrigin = origin
	x.repoClient = client
	x.repoKeys = config.RepoSigningKeys
	return x, nil
}

func (x *Exchanger) verifyRepoHost(ctx context.Context) error {
	did, err := syntax.ParseDID(x.repoDID)
	if err != nil {
		return repository.ErrTarget
	}
	origin, _, err := x.repoKeys.ResolveRepoSource(ctx, did, true)
	if err != nil || !exactResolvedOrigin(origin, x.repoOrigin) {
		return errors.New("spacecredential: resolved repository host does not match pinned origin")
	}
	return nil
}

func (c *Credential) calendarAudience(request *http.Request, endpoint string) (string, error) {
	if _, err := calendar.ParseSpaceURI(c.spaceURI); err != nil {
		return "", repository.ErrTarget
	}
	return c.repositoryAudience(request, endpoint, func(collection string) bool { return calendar.AllowedCollectionFor(c.spaceURI, collection) })
}

func (c *Credential) repositoryAudience(request *http.Request, endpoint string, allowed func(string) bool) (string, error) {
	query, queryErr := url.ParseQuery(request.URL.RawQuery)
	if queryErr != nil || request.Method != http.MethodGet || len(query["space"]) != 1 || query.Get("space") != spaceuri.Wire(c.spaceURI) {
		return "", repository.ErrTarget
	}
	if len(query["repo"]) != 1 || query.Get("repo") != c.repoDID {
		return "", repository.ErrTarget
	}
	switch endpoint {
	case "com.atproto.space.listRecords", "com.atproto.space.getRecord":
		if len(query["collection"]) != 1 || !allowed(query.Get("collection")) {
			return "", repository.ErrTarget
		}
	case "com.atproto.space.getRepo", "com.atproto.space.getLatestCommit":
	default:
		return "", repository.ErrTarget
	}
	return c.repoDID, nil
}
