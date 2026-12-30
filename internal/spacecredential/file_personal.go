package spacecredential

import (
	"errors"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/repository"
)

// FilePersonalConfig binds a file credential exchange and authenticated source
// reader to one actor-owned file Space and its resolved PDS.
type FilePersonalConfig struct {
	Config
	RepoDID         string
	RepoOrigin      string
	RepoSigningKeys RepoSigningKeyResolver
}

func NewFilePersonal(config FilePersonalConfig) (*Exchanger, error) {
	if _, err := syntax.ParseDID(config.RepoDID); err != nil || config.RepoSigningKeys == nil {
		return nil, repository.ErrTarget
	}
	x, err := newExchanger(config.Config, fileauthority.Namespace(config.SpaceURI))
	if err != nil {
		return nil, err
	}
	actor, err := parseFilePersonalSpaceURI(config.SpaceURI)
	if err != nil || actor != config.RepoDID || x.origin == "" {
		return nil, repository.ErrTarget
	}
	var client *http.Client
	var origin string
	if config.PrivateFixture != nil {
		client, origin, err = config.PrivateFixture.ProviderClient(config.RepoOrigin)
	} else {
		client, origin, err = oauthclient.NewPinnedHTTPClientWithResolver(config.RepoOrigin, config.AllowHTTP, config.Resolver)
	}
	if err != nil || origin != x.origin {
		return nil, repository.ErrTarget
	}
	x.repoDID, x.repoOrigin, x.repoClient, x.repoKeys = config.RepoDID, origin, client, config.RepoSigningKeys
	return x, nil
}

// MatchesFilePersonalTarget reports whether this exchanger was constructed for
// the exact pinned actor file Space. It exposes no credential material.
func (x *Exchanger) MatchesFilePersonalTarget(origin, actorDID, spaceKey string) bool {
	ns := fileauthority.PersonalSpaceType
	if x == nil || !x.fileOnly || x.origin != origin || x.repoOrigin != origin || x.repoDID != actorDID {
		return false
	}
	actor, err := parseFilePersonalSpaceURI(x.spaceURI)
	if err != nil || actor != actorDID {
		return false
	}
	key, err := syntax.ParseRecordKey(spaceKey)
	return err == nil && key.String() == spaceKey && x.spaceURI == "at://"+actorDID+"/space/"+ns+"/"+spaceKey
}

func parseFilePersonalSpaceURI(raw string) (string, error) {
	if !strings.HasPrefix(raw, "at://") || strings.ContainsAny(raw, "?# \t\r\n") {
		return "", errors.New("spacecredential: exact file personal Space URI is required")
	}
	parts := strings.Split(strings.TrimPrefix(raw, "at://"), "/")
	if len(parts) != 4 || parts[1] != "space" || parts[2] != fileauthority.PersonalSpaceType {
		return "", errors.New("spacecredential: exact file personal Space URI is required")
	}
	actor, err := syntax.ParseDID(parts[0])
	if err != nil || parts[3] == "*" {
		return "", errors.New("spacecredential: invalid file personal Space target")
	}
	key, err := syntax.ParseRecordKey(parts[3])
	if err != nil || key.String() != parts[3] {
		return "", errors.New("spacecredential: invalid file personal Space target")
	}
	return actor.String(), nil
}

func (c *Credential) filePersonalAudience(request *http.Request, endpoint string) (string, error) {
	actor, err := parseFilePersonalSpaceURI(c.spaceURI)
	query, queryErr := url.ParseQuery(request.URL.RawQuery)
	if err != nil || queryErr != nil || actor != c.repoDID || request.Method != http.MethodGet || request.Body != nil && request.Body != http.NoBody || len(query["space"]) != 1 || query.Get("space") != spaceuri.Wire(c.spaceURI) || len(query["repo"]) != 1 || query.Get("repo") != actor {
		return "", repository.ErrTarget
	}
	switch endpoint {
	case "com.atproto.space.listRecords", "com.atproto.space.getRecord":
		if len(query["collection"]) != 1 || !fileauthority.AllowedCollection(query.Get("collection")) {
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
	case "com.atproto.space.getBlob":
		if len(query["cid"]) != 1 || !validBlobCID(query.Get("cid")) {
			return "", repository.ErrTarget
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
		case "cid":
			if endpoint != "com.atproto.space.getBlob" {
				return "", repository.ErrTarget
			}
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
