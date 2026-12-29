package oauthclient

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

const inboxAtmailKey = "atmail"

// Ordinary Inbox consent stays unchanged. Only the exact additional Atmail
// grant can extend a resumed session, and every resource still checks its lane.
func inboxAtmailScopes(scopes []string) (base, extra []string) {
	extra = []string{"atproto"}
	for _, scope := range scopes {
		if strings.HasPrefix(scope, "space:"+atmail.MailboxSpaceType+"?") || strings.HasPrefix(scope, "space:"+atmail.StoreSpaceType+"?") || scope == "repo:"+atmail.DeclarationCollection {
			extra = append(extra, scope)
		} else {
			base = append(base, scope)
		}
	}
	return
}
func validateInboxSessionGrant(scopes []string, actor, key string) error {
	scopes, _ = withoutOptions(scopes, actor)
	if ValidateInboxLoginGrant(scopes, actor, key) == nil || validateLegacyBundledInboxGrant(scopes, actor, key) == nil {
		return nil
	}
	base, extra := inboxAtmailScopes(scopes)
	if (ValidateInboxLoginGrant(base, actor, key) != nil && validateLegacyBundledInboxGrant(base, actor, key) != nil) || ValidateAtmailGrant(extra, actor, inboxAtmailKey) != nil {
		return repository.ErrUnauthorized
	}
	return nil
}
func validAtmailInboxRequest(req *http.Request, endpoint, actor string) bool {
	if endpoint == delegationEndpoint || endpoint == "com.atproto.space.getSpace" || endpoint == "com.atproto.memberspace.listMembers" {
		if validSpaceRequest(req, endpoint, actor, inboxAtmailKey, atmail.MailboxSpaceType, nil, false, false) {
			return true
		}
		if endpoint != "com.atproto.memberspace.listMembers" {
			return validSpaceRequest(req, endpoint, actor, inboxAtmailKey, atmail.StoreSpaceType, nil, false, false)
		}
		return false
	}
	if endpoint == "com.atproto.space.getRecord" {
		return validAtmailOwnRecordGet(req, actor)
	}
	if req.Method != http.MethodPost || req.URL.RawQuery != "" || req.URL.RawPath != "" || req.URL.Fragment != "" || req.URL.Opaque != "" || req.URL.User != nil || req.URL.ForceQuery || req.Body == nil {
		return false
	}
	switch endpoint {
	case "com.atproto.space.createSpace", "com.atproto.space.updateSpace", "com.atproto.space.createRecord", "com.atproto.space.applyWrites", "com.atproto.repo.putRecord", "com.atproto.repo.deleteRecord":
	default:
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, 2_000_001))
	_ = req.Body.Close()
	if err != nil || len(raw) > 2_000_000 {
		return false
	}
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(raw)), nil }
	req.Body, _ = req.GetBody()
	req.ContentLength = int64(len(raw))
	req.TransferEncoding = nil
	fields, ok := personalRequestFields(raw)
	if !ok {
		return false
	}
	switch endpoint {
	case "com.atproto.space.createSpace":
		policy, ok := personalRequestFields(fields["policy"])
		if !ok || len(fields) != 3 || !personalStringField(fields, "skey", inboxAtmailKey) {
			return false
		}
		if personalStringField(fields, "spaceType", atmail.MailboxSpaceType) {
			return len(policy) == 3 && personalStringField(policy, "$type", "com.atproto.memberspace.policy") && bytes.Equal(policy["publicWrite"], []byte("true")) && bytes.Equal(policy["publicRead"], []byte("false"))
		}
		if personalStringField(fields, "spaceType", atmail.StoreSpaceType) {
			return len(policy) == 1 && personalStringField(policy, "$type", "com.atproto.personalspace.policy")
		}
		return false
	case "com.atproto.space.updateSpace":
		policy, ok := personalRequestFields(fields["policy"])
		wantSpace := spaceuri.Wire("at://" + actor + "/space/" + atmail.MailboxSpaceType + "/" + inboxAtmailKey)
		publicWrite := bytes.Equal(policy["publicWrite"], []byte("true")) || bytes.Equal(policy["publicWrite"], []byte("false"))
		return ok && len(fields) == 2 && personalStringField(fields, "space", wantSpace) && len(policy) == 3 && personalStringField(policy, "$type", "com.atproto.memberspace.policy") && bytes.Equal(policy["publicRead"], []byte("false")) && publicWrite
	case "com.atproto.repo.putRecord":
		return len(fields) == 4 && personalStringField(fields, "repo", actor) && personalStringField(fields, "collection", atmail.DeclarationCollection) && personalStringField(fields, "rkey", "self") && json.Valid(fields["record"])
	case "com.atproto.repo.deleteRecord":
		return len(fields) == 3 && personalStringField(fields, "repo", actor) && personalStringField(fields, "collection", atmail.DeclarationCollection) && personalStringField(fields, "rkey", "self")
	case "com.atproto.space.applyWrites":
		return validAtmailStoreApplyWrites(fields, actor)
	default:
		var space, key string
		if len(fields) != 6 || !personalStringField(fields, "repo", actor) || !personalStringField(fields, "collection", atmail.DeliveryCollection) || !bytes.Equal(fields["validate"], []byte("false")) || json.Unmarshal(fields["space"], &space) != nil || json.Unmarshal(fields["rkey"], &key) != nil {
			return false
		}
		return validAtmailMailboxWireSpace(space) && validRecordKey(key) && json.Valid(fields["record"])
	}
}

func validAtmailOwnRecordGet(req *http.Request, actor string) bool {
	if req.Method != http.MethodGet || req.URL.RawPath != "" || req.URL.Fragment != "" || req.URL.Opaque != "" || req.URL.User != nil || (req.Body != nil && req.Body != http.NoBody) {
		return false
	}
	query, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(query) != 4 || len(query["space"]) != 1 || len(query["repo"]) != 1 || len(query["collection"]) != 1 || len(query["rkey"]) != 1 {
		return false
	}
	if query.Get("repo") != actor || !validRecordKey(query.Get("rkey")) {
		return false
	}
	space := query.Get("space")
	collection := query.Get("collection")
	if collection == atmail.DeliveryCollection && validAtmailMailboxWireSpace(space) {
		return true
	}
	wantStore := spaceuri.Wire("at://" + actor + "/space/" + atmail.StoreSpaceType + "/" + inboxAtmailKey)
	return space == wantStore && slices.Contains(atmailStoreCollections, collection)
}

func validAtmailStoreApplyWrites(fields map[string]json.RawMessage, actor string) bool {
	wantStore := spaceuri.Wire("at://" + actor + "/space/" + atmail.StoreSpaceType + "/" + inboxAtmailKey)
	if len(fields) != 4 || !personalStringField(fields, "space", wantStore) || !personalStringField(fields, "repo", actor) || !bytes.Equal(fields["validate"], []byte("false")) {
		return false
	}
	var writes []json.RawMessage
	if json.Unmarshal(fields["writes"], &writes) != nil || len(writes) == 0 || len(writes) > 10 {
		return false
	}
	for _, rawWrite := range writes {
		entry, ok := personalRequestFields(rawWrite)
		var collection, rkey string
		if !ok || len(entry) != 4 || !personalStringField(entry, "$type", "com.atproto.space.applyWrites#create") || json.Unmarshal(entry["collection"], &collection) != nil || json.Unmarshal(entry["rkey"], &rkey) != nil {
			return false
		}
		if !slices.Contains(atmailStoreCollections, collection) || !validRecordKey(rkey) || !json.Valid(entry["value"]) {
			return false
		}
	}
	return true
}

func validAtmailMailboxWireSpace(space string) bool {
	parts := strings.Split(space, "/")
	if len(parts) != 4 || parts[0] != "at:space" || parts[2] != atmail.MailboxSpaceType || spaceuri.Wire(spaceuri.Internal(space)) != space {
		return false
	}
	if _, err := syntax.ParseDID(parts[1]); err != nil {
		return false
	}
	return validRecordKey(parts[3])
}

func validRecordKey(key string) bool {
	_, err := syntax.ParseRecordKey(key)
	return err == nil && key != "*"
}
