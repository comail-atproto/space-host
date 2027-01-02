package oauthclient

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/dropbat"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

// DropbatScopes only lets Comail read the member's own private dropb.at files.
// A read_self grant cannot create, change, delete or share anything, and it
// cannot mint a credential for the Space.
func DropbatScopes(actor string) ([]string, error) {
	did, key, err := parseSteadyTarget(actor, dropbat.SpaceKey)
	if err != nil {
		return nil, err
	}
	return []string{"atproto", formatSpaceGrant(spaceGrant{spaceType: dropbat.SpaceType, authority: did.String(), skey: key.String(), collection: dropbat.Collections, action: []string{"read_self"}})}, nil
}

const (
	dropbatPublicScope = "repo:" + dropbat.FileCollection + "?action=update&action=delete"
	dropbatUploadScope = "blob:*/*"
)

// DropbatChangeScopes also lets Comail change those files, and lists the files
// that the member shared. Comail asks for it only when the member selects it.
func DropbatChangeScopes(actor string) ([]string, error) {
	did, key, err := parseSteadyTarget(actor, dropbat.SpaceKey)
	if err != nil {
		return nil, err
	}
	private, shared := dropbatChangeGrants(did.String(), key.String())
	return []string{"atproto", formatSpaceGrant(private), formatSpaceGrant(shared), dropbatPublicScope, dropbatUploadScope}, nil
}

func dropbatStartScopes(actor string, changes bool) ([]string, error) {
	if changes {
		return DropbatChangeScopes(actor)
	}
	return DropbatScopes(actor)
}

// dropbatClientScopes lists everything that Comail may ask for. A sign-in asks
// for one of the two permissions only.
func dropbatClientScopes(actor string) ([]string, error) {
	read, err := DropbatScopes(actor)
	if err != nil {
		return nil, err
	}
	changes, err := DropbatChangeScopes(actor)
	return append(read, changes[1:]...), err
}

func dropbatChangeGrants(actor, key string) (private, shared spaceGrant) {
	private = spaceGrant{spaceType: dropbat.SpaceType, authority: actor, skey: key, collection: dropbat.Collections,
		action: []string{"read_self", "create", "update", "delete"}, manage: []string{"create"}}
	// Each shared file has its own Space with a random key.
	shared = spaceGrant{spaceType: dropbat.SharedSpaceType, authority: actor, skey: "*", collection: []string{dropbat.FileCollection},
		action: []string{"read_self", "update"}, manage: []string{"delete"}}
	return private, shared
}

// parseOwnSpaceGrant reads a grant for one of the member's own Spaces. Some hosts
// write the member's own authority as self or leave it out.
func parseOwnSpaceGrant(scope, actor string) (spaceGrant, error) {
	if position, query, ok := strings.Cut(scope, "?"); ok {
		fields := slices.DeleteFunc(strings.Split(query, "&"), func(field string) bool { return field == "authority=self" })
		if !slices.ContainsFunc(fields, func(field string) bool { return strings.HasPrefix(field, "authority=") }) {
			fields = append(fields, "authority="+actor)
		}
		scope = position + "?" + strings.Join(fields, "&")
	}
	return parseSpaceGrantAuthority(scope, true)
}

// ValidateDropbatGrant accepts DropbatScopes or DropbatChangeScopes, and nothing
// wider.
func ValidateDropbatGrant(scopes []string, actor string) error {
	if _, _, err := parseSteadyTarget(actor, dropbat.SpaceKey); err != nil {
		return err
	}
	if !slices.Contains(scopes, "atproto") {
		return repository.ErrUnauthorized
	}
	private, shared := dropbatChangeGrants(actor, dropbat.SpaceKey)
	var found []string
	var grants []spaceGrant
	for _, scope := range scopes {
		if !strings.HasPrefix(scope, "space:") {
			found = append(found, scope)
			continue
		}
		grant, err := parseOwnSpaceGrant(scope, actor)
		if err != nil {
			return repository.ErrUnauthorized
		}
		grants = append(grants, grant)
	}
	read := private
	read.action, read.manage = []string{"read_self"}, nil
	for _, grant := range joinDropbatGrants(grants) {
		// These names have a space, so no granted scope can have the same name.
		switch {
		case sameDropbatGrant(grant, read):
			found = append(found, "read private")
		case sameDropbatGrant(grant, private):
			found = append(found, "change private")
		case sameDropbatGrant(grant, shared):
			found = append(found, "change shared")
		default:
			return repository.ErrUnauthorized
		}
	}
	if !sameStringSet(found, []string{"atproto", "read private"}) && !sameStringSet(found, []string{"atproto", "change private", "change shared", dropbatPublicScope, dropbatUploadScope}) {
		return repository.ErrUnauthorized
	}
	return nil
}

// joinDropbatGrants is joinSplitSpaceGrants for grants that are already parsed,
// so it also joins those where the host left out a default.
func joinDropbatGrants(grants []spaceGrant) []spaceGrant {
	var joined []spaceGrant
	for _, grant := range grants {
		if len(grant.collection) != 0 {
			joined = append(joined, grant)
		}
	}
	for _, management := range grants {
		if len(management.collection) != 0 {
			continue
		}
		index := slices.IndexFunc(joined, func(records spaceGrant) bool {
			return len(records.manage) == 0 && records.spaceType == management.spaceType && records.authority == management.authority && records.skey == management.skey &&
				!slices.ContainsFunc(management.action, func(action string) bool { return !slices.Contains(records.action, action) })
		})
		if index < 0 {
			return grants
		}
		joined[index].manage = management.manage
	}
	return joined
}

func sameDropbatGrant(got, want spaceGrant) bool {
	return got.spaceType == want.spaceType && got.authority == want.authority && got.skey == want.skey &&
		sameStringSet(got.collection, want.collection) && sameStringSet(got.action, want.action) && sameStringSet(got.manage, want.manage)
}

// StartWithDropbatChanges asks for DropbatChangeScopes instead of the read-only
// permission.
func (m *Manager) StartWithDropbatChanges(ctx context.Context) (StartResult, error) {
	if m == nil || m.profile != grantDropbat {
		return StartResult{}, repository.ErrUnauthorized
	}
	return m.start(ctx, LoginOptions{}, true)
}

// MayChange reports whether the member allowed changes to their dropb.at files.
func (d *SessionDoer) MayChange() bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.profile == grantDropbat && d.session != nil && d.session.Data != nil && slices.Contains(d.session.Data.Scopes, dropbatUploadScope)
}

// NewDropbat creates the manager for the separate dropb.at permissions. The
// member's Comail sign-in never includes it.
func NewDropbat(cfg Config, store oauth.ClientAuthStore) (*Manager, error) {
	cfg.SpaceKey = dropbat.SpaceKey
	return newManager(cfg, store, grantDropbat)
}

const maxDropbatRequestBytes = 1 << 20

// validDropbatRequest accepts only requests for the member's own repository,
// in the Spaces and collections of dropb.at.
func validDropbatRequest(request *http.Request, endpoint, actor string) bool {
	if request.URL.User != nil || request.URL.RawPath != "" || request.URL.Fragment != "" || request.URL.Opaque != "" || request.URL.ForceQuery {
		return false
	}
	if request.Method == http.MethodPost {
		return request.URL.RawQuery == "" && validDropbatChange(request, endpoint, actor)
	}
	query, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || request.Method != http.MethodGet || (request.Body != nil && request.Body != http.NoBody) {
		return false
	}
	allowed := map[string][]string{
		"com.atproto.space.listRecords": {"space", "repo", "collection", "excludeValues", "limit", "cursor"},
		"com.atproto.space.getRecord":   {"space", "repo", "collection", "rkey"},
		"com.atproto.space.getBlob":     {"space", "repo", "cid"},
		"com.atproto.space.listSpaces":  {"spaceDid", "spaceType", "limit", "cursor"},

		"com.atproto.space.getLatestCommit": {"space", "repo"},
	}[endpoint]
	for name, values := range query {
		if len(values) != 1 || !slices.Contains(allowed, name) {
			return false
		}
	}
	if endpoint == "com.atproto.space.listSpaces" {
		return query.Get("spaceDid") == actor && query.Get("spaceType") == dropbat.SharedSpaceType && validDropbatLimit(query)
	}
	if query.Get("repo") != actor {
		return false
	}
	collections := dropbatCollections(query.Get("space"), actor)
	switch endpoint {
	case "com.atproto.space.listRecords":
		return slices.Contains(collections, query.Get("collection")) && validDropbatLimit(query)
	case "com.atproto.space.getRecord":
		_, err := syntax.ParseRecordKey(query.Get("rkey"))
		return err == nil && slices.Contains(collections, query.Get("collection"))
	case "com.atproto.space.getLatestCommit":
		return collections != nil
	case "com.atproto.space.getBlob":
		_, err := syntax.ParseCID(query.Get("cid"))
		return err == nil && collections != nil
	}
	return false
}

func validDropbatLimit(query url.Values) bool {
	limit, err := strconv.Atoi(query.Get("limit"))
	return err == nil && limit >= 1 && limit <= 100
}

// dropbatCollections returns nil for a Space that is not the member's own.
func dropbatCollections(space, actor string) []string {
	if space == spaceuri.Wire(dropbat.SpaceURI(actor)) {
		return dropbat.Collections
	}
	if dropbat.SharedSpaceKey(space, actor) != "" {
		return []string{dropbat.FileCollection}
	}
	return nil
}

func validDropbatChange(request *http.Request, endpoint, actor string) bool {
	if endpoint == "com.atproto.repo.uploadBlob" {
		return request.Body != nil && request.ContentLength >= 0 && request.ContentLength <= dropbat.MaxFileBytes && request.Header.Get("Content-Type") != ""
	}
	if request.GetBody == nil || request.ContentLength > maxDropbatRequestBytes || request.Header.Get("Content-Type") != "application/json" {
		return false
	}
	body, err := request.GetBody()
	if err != nil {
		return false
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, maxDropbatRequestBytes+1))
	if err != nil || len(data) > maxDropbatRequestBytes {
		return false
	}
	var input struct {
		Space, Repo, Collection, RKey, SpaceType, SKey, SwapRecord, SwapCommit string
		Policy                                                                 map[string]any
		Writes                                                                 []dropbatWrite
	}
	if json.Unmarshal(data, &input) != nil {
		return false
	}
	switch endpoint {
	case "com.atproto.space.createSpace":
		return input.SpaceType == dropbat.SpaceType && input.SKey == dropbat.SpaceKey && len(input.Policy) == 1 && input.Policy["$type"] == dropbat.PersonalPolicy
	case "com.atproto.space.deleteSpace":
		return dropbat.SharedSpaceKey(input.Space, actor) != ""
	case "com.atproto.space.applyWrites":
		collections := dropbatCollections(input.Space, actor)
		return input.Repo == actor && len(input.Writes) > 0 && !slices.ContainsFunc(input.Writes, func(write dropbatWrite) bool { return !write.within(collections) })
	case "com.atproto.repo.applyWrites":
		// The PDS refuses the change if the public repository is a newer one.
		return input.Repo == actor && len(input.Writes) == 1 && input.SwapCommit != "" &&
			input.Writes[0].Type == endpoint+"#update" && input.Writes[0].within([]string{dropbat.FileCollection})
	case "com.atproto.repo.deleteRecord":
		_, err := syntax.ParseRecordKey(input.RKey)
		return err == nil && input.Repo == actor && input.Collection == dropbat.FileCollection && input.SwapRecord != ""
	}
	return false
}

type dropbatWrite struct {
	Type       string `json:"$type"`
	Collection string
	RKey       string
}

func (w dropbatWrite) within(collections []string) bool {
	_, err := syntax.ParseRecordKey(w.RKey)
	return err == nil && slices.Contains(collections, w.Collection)
}
