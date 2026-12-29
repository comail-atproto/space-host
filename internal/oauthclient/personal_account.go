package oauthclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

func personalAccountProfile(kind string) (grantProfile, string, []string, error) {
	switch kind {
	case "contacts":
		return grantContactsAccount, contacts.SpaceType, []string{contacts.ContactCollection, contacts.OperationCollection}, nil
	case "files":
		return grantFilesAccount, fileauthority.PersonalSpaceType, privateFileCollections, nil
	default:
		return grantSteady, "", nil, errors.New("oauthclient: unsupported personal profile")
	}
}

// PersonalAccountScopes permits creation and append-only data in one private
// Space. It cannot update membership, delete the Space or access another profile.
func PersonalAccountScopes(kind, actor, key string) ([]string, error) {
	_, ns, collections, err := personalAccountProfile(kind)
	if err != nil {
		return nil, err
	}
	did, rkey, err := parseSteadyTarget(actor, key)
	if err != nil {
		return nil, err
	}
	grant := spaceGrant{spaceType: ns, authority: did.String(), skey: rkey.String(), collection: collections, action: []string{"read", "create"}, manage: []string{"create"}}
	return []string{"atproto", formatSpaceGrant(grant)}, nil
}

func ValidatePersonalAccountGrant(scopes []string, kind, actor, key string) error {
	profile, ns, collections, err := personalAccountProfile(kind)
	if err != nil {
		return err
	}
	did, rkey, err := parseSteadyTarget(actor, key)
	if err != nil {
		return err
	}
	scopes = expandProfilePermissionSetScopes(scopes, profile, did.String(), rkey.String(), "")
	if len(scopes) != 2 {
		return repository.ErrUnauthorized
	}
	identity, spaces := 0, 0
	for _, scope := range scopes {
		if scope == "atproto" {
			identity++
			continue
		}
		g, err := parseSpaceGrant(scope)
		if err != nil || g.spaceType != ns || g.authority != did.String() || g.skey != rkey.String() || !sameStringSet(g.collection, collections) || !sameStringSet(g.action, []string{"read", "create"}) || !sameStringSet(g.manage, []string{"create"}) {
			return repository.ErrUnauthorized
		}
		spaces++
	}
	if identity != 1 || spaces != 1 {
		return repository.ErrUnauthorized
	}
	return nil
}

func NewPersonalAccount(cfg Config, kind string, store oauth.ClientAuthStore) (*Manager, error) {
	profile, _, _, err := personalAccountProfile(kind)
	if err != nil {
		return nil, err
	}
	return newManager(cfg, store, profile)
}

func (m *Manager) EnsurePersonalSpace(ctx context.Context, sessionID string) error {
	if m == nil {
		return repository.ErrUnauthorized
	}
	kind := personalAccountKind(m.profile)
	if kind == "" {
		return repository.ErrUnauthorized
	}
	_, ns, _, _ := personalAccountProfile(kind)
	session, err := m.AcquireDoer(ctx, sessionID)
	if err != nil {
		return err
	}
	defer session.Close()
	client, err := spaceprovision.New(spaceprovision.Config{Origin: m.origin, DID: m.did.String(), SpaceKey: m.spaceKey, SpaceType: ns, AllowHTTP: m.allowHTTP}, session)
	if err != nil {
		return err
	}
	_, err = client.Ensure(ctx)
	return err
}

func personalAccountKind(profile grantProfile) string {
	if profile == grantContactsAccount {
		return "contacts"
	}
	if profile == grantFilesAccount {
		return "files"
	}
	return ""
}

func validPersonalAccountRequest(req *http.Request, endpoint, actor, key, kind string) bool {
	_, ns, collections, err := personalAccountProfile(kind)
	if err != nil {
		return false
	}
	if endpoint != "com.atproto.space.createSpace" {
		return validPersonalSpaceRequest(req, endpoint, actor, key, ns, collections, kind == "files")
	}
	return validSpaceCreationRequest(req, ns, key)
}

func validSpaceCreationRequest(req *http.Request, ns, key string) bool {
	if req.Method != http.MethodPost || req.URL.RawQuery != "" || req.URL.RawPath != "" || req.URL.Fragment != "" || req.URL.Opaque != "" || req.URL.User != nil || req.URL.ForceQuery || req.Body == nil {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(req.Body, 8193))
	_ = req.Body.Close()
	if err != nil || len(data) > 8192 {
		return false
	}
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
	req.Body, _ = req.GetBody()
	req.ContentLength = int64(len(data))
	req.TransferEncoding = nil
	fields, ok := personalRequestFields(data)
	if !ok || len(fields) != 3 || !personalStringField(fields, "spaceType", ns) || !personalStringField(fields, "skey", key) {
		return false
	}
	return spaceprovision.IsPrivateMembersPolicy(fields["policy"])
}
