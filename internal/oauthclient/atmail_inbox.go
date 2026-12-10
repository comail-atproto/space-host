package oauthclient

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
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
		if strings.HasPrefix(scope, "space:"+atmail.MailboxSpaceType+"?") || scope == "repo:"+atmail.DeclarationCollection {
			extra = append(extra, scope)
		} else {
			base = append(base, scope)
		}
	}
	return
}
func validateInboxSessionGrant(scopes []string, actor, key string) error {
	if ValidateInboxLoginGrant(scopes, actor, key) == nil {
		return nil
	}
	base, extra := inboxAtmailScopes(scopes)
	if ValidateInboxLoginGrant(base, actor, key) != nil || ValidateAtmailGrant(extra, actor, inboxAtmailKey) != nil {
		return repository.ErrUnauthorized
	}
	return nil
}
func validAtmailInboxRequest(req *http.Request, endpoint, actor string) bool {
	if endpoint == delegationEndpoint || endpoint == "com.atproto.space.getSpace" || endpoint == "com.atproto.memberspace.listMembers" {
		return validSpaceRequest(req, endpoint, actor, inboxAtmailKey, atmail.MailboxSpaceType, nil, false, false)
	}
	if req.Method != http.MethodPost || req.URL.RawQuery != "" || req.URL.RawPath != "" || req.URL.Fragment != "" || req.URL.Opaque != "" || req.URL.User != nil || req.URL.ForceQuery || req.Body == nil {
		return false
	}
	if endpoint != "com.atproto.space.createSpace" && endpoint != "com.atproto.space.createRecord" && endpoint != "com.atproto.repo.putRecord" {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, 1_000_001))
	_ = req.Body.Close()
	if err != nil || len(raw) > 1_000_000 {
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
		return ok && len(fields) == 3 && personalStringField(fields, "spaceType", atmail.MailboxSpaceType) && personalStringField(fields, "skey", inboxAtmailKey) && len(policy) == 3 && personalStringField(policy, "$type", "com.atproto.memberspace.policy") && bytes.Equal(policy["publicWrite"], []byte("true")) && bytes.Equal(policy["publicRead"], []byte("false"))
	case "com.atproto.repo.putRecord":
		return len(fields) == 4 && personalStringField(fields, "repo", actor) && personalStringField(fields, "collection", atmail.DeclarationCollection) && personalStringField(fields, "rkey", "self") && json.Valid(fields["record"])
	default:
		var space, key string
		if len(fields) != 6 || !personalStringField(fields, "repo", actor) || !personalStringField(fields, "collection", atmail.DeliveryCollection) || !bytes.Equal(fields["validate"], []byte("false")) || json.Unmarshal(fields["space"], &space) != nil || json.Unmarshal(fields["rkey"], &key) != nil {
			return false
		}
		parts := strings.Split(space, "/")
		if len(parts) != 4 || parts[0] != "at:space" || parts[2] != atmail.MailboxSpaceType || spaceuri.Wire(spaceuri.Internal(space)) != space {
			return false
		}
		if _, err := syntax.ParseDID(parts[1]); err != nil {
			return false
		}
		if _, err := syntax.ParseRecordKey(parts[3]); err != nil || parts[3] == "*" {
			return false
		}
		if _, err := syntax.ParseRecordKey(key); err != nil || key == "*" {
			return false
		}
		return json.Valid(fields["record"])
	}
}
