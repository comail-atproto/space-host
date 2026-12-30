package officialspaces

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sort"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

const calendarWriterLimit = 100

var ErrCalendarDiscovery = errors.New("officialspaces: calendar discovery failed")

var errWriterLimit = errors.New("officialspaces: writer inventory exceeds limit")

type CalendarAuthorityConfig struct {
	Origin, SpaceURI, Epoch string
	AllowHTTP               bool
	RepoSigningKeys         spacecredential.RepoSigningKeyResolver
}

// CalendarAuthority exposes only authenticated writer discovery. It has no
// record, blob, membership-management, or owner-OAuth operations.
type CalendarAuthority struct {
	client    *Client
	allowHTTP bool
}

// CalendarRepository contains authority hints and an independently resolved
// repository target. Authority revision/hash hints may lag the source PDS and
// cannot replace an authenticated, complete repository read.
type CalendarRepository struct {
	Target                      Target
	RepoRevision, SpaceRevision string
	Hash                        [sha256.Size]byte
}

func (r CalendarRepository) String() string   { return "officialspaces.CalendarRepository(redacted)" }
func (r CalendarRepository) GoString() string { return r.String() }
func NewCalendarAuthority(config CalendarAuthorityConfig, reader CredentialSource) (*CalendarAuthority, error) {
	authority, e := calendar.ParseSpaceURI(config.SpaceURI)
	if e != nil || config.Epoch != CalendarEpochForSpace(config.SpaceURI) || CalendarEpochForSpace(config.SpaceURI) == "" || reader == nil || config.RepoSigningKeys == nil {
		return nil, repository.ErrTarget
	}
	origin, e := cleanOrigin(config.Origin, config.AllowHTTP)
	if e != nil {
		return nil, repository.ErrTarget
	}
	target := Target{Origin: origin, SpaceURI: config.SpaceURI, RepoDID: authority, Epoch: config.Epoch}
	client := &Client{origin: origin, target: target, reader: reader, repoKeys: config.RepoSigningKeys}
	return &CalendarAuthority{client: client, allowHTTP: config.AllowHTTP}, nil
}

// DiscoverRepositories exhausts the Space authority's bounded writer inventory
// and freshly resolves each DID's PDS and signing key. Pagination can observe
// updates and is not a transaction or proof of calendar membership/completeness.
func (c *CalendarAuthority) DiscoverRepositories(ctx context.Context) ([]CalendarRepository, error) {
	result, err := c.listRepositories(ctx)
	if err != nil {
		if errors.Is(err, errWriterLimit) {
			return nil, ErrCalendarDiscovery
		}
		return nil, err
	}
	for i := range result {
		did, e := syntax.ParseDID(result[i].Target.RepoDID)
		if e != nil {
			return nil, ErrCalendarDiscovery
		}
		origin, key, e := c.client.repoKeys.ResolveRepoSource(ctx, did, true)
		if e != nil || key == nil {
			return nil, ErrCalendarDiscovery
		}
		origin, e = cleanOrigin(origin, c.allowHTTP)
		if e != nil {
			return nil, ErrCalendarDiscovery
		}
		result[i].Target = Target{Origin: origin, SpaceURI: c.client.target.SpaceURI, RepoDID: did.String(), Epoch: c.client.target.Epoch}
	}
	return result, nil
}

func (c *CalendarAuthority) listRepositories(ctx context.Context) ([]CalendarRepository, error) {
	if c == nil || c.client == nil {
		return nil, ErrCalendarDiscovery
	}
	var result []CalendarRepository
	err := c.client.withReader(ctx, func(credential ScopedDoer) error {
		repos := map[string]CalendarRepository{}
		cursor := ""
		totalBytes, items := 0, 0
		for page := 0; page < 100; page++ {
			entries, next, size, e := c.writerPage(ctx, credential, cursor)
			if e != nil {
				return e
			}
			totalBytes += size
			if totalBytes > 8*1024*1024 {
				return ErrCalendarDiscovery
			}
			for _, r := range entries {
				if r.SpaceRevision <= cursor {
					return ErrCalendarDiscovery
				}
				cursor = r.SpaceRevision
				items++
				if items > 4096 {
					return ErrCalendarDiscovery
				}
				if r.removed {
					delete(repos, r.Target.RepoDID)
				} else {
					repos[r.Target.RepoDID] = r.CalendarRepository
				}
				if len(repos) > calendarWriterLimit {
					return errors.Join(ErrCalendarDiscovery, errWriterLimit)
				}
			}
			if len(entries) == 0 {
				result = make([]CalendarRepository, 0, len(repos))
				for _, r := range repos {
					result = append(result, r)
				}
				sort.Slice(result, func(i, j int) bool { return result[i].Target.RepoDID < result[j].Target.RepoDID })
				return nil
			}
			if next != cursor {
				return ErrCalendarDiscovery
			}
		}
		return ErrCalendarDiscovery
	})
	if err != nil {
		if errors.Is(err, ErrCalendarDiscovery) {
			return nil, err
		}
		return nil, errors.Join(ErrCalendarDiscovery, err)
	}
	return result, nil
}

// writerPage reads one page of writer changes after cursor, at most 100. It
// also returns the next cursor and the size of the response.
func (c *CalendarAuthority) writerPage(ctx context.Context, credential ScopedDoer, cursor string) ([]calendarRepositoryUpdate, string, int, error) {
	query := url.Values{"space": {wireSpaceURI(c.client.target)}, "limit": {"100"}}
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	response, err := c.client.request(ctx, credential, http.MethodGet, "com.atproto.space.listWriters", query, nil, "", "application/json")
	if err != nil {
		return nil, "", 0, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, "", 0, decodeProviderError(response)
	}
	encoded, err := io.ReadAll(io.LimitReader(response.Body, maxJSONResponse+1))
	if err != nil || len(encoded) > maxJSONResponse {
		return nil, "", 0, ErrCalendarDiscovery
	}
	entries, next, err := decodeCalendarRepositories(encoded)
	return entries, next, len(encoded), err
}
