package oauthclient

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

const (
	// AtmosphereMailScope is everything that a member allows when they join
	// Atmosphere Mail. The published permission set gives the consent screen its
	// words. No Comail sign-in asks for it.
	AtmosphereMailScope = "include:" + incoming.PermissionSet
	// AtmosphereMailCallbackPath is a page of Inbox, which knows who is signed in.
	AtmosphereMailCallbackPath = "/account/atmosphere-mail/callback"

	maxAtmosphereMailRequest = 64 << 10
	// A delivery of the bridge holds the text of the message, up to 512 KiB.
	maxAtmailRecordRequest = 2 << 20
)

// openMail names what one way of taking mail from other apps needs on a member's
// host: a Space that anyone may write to, the record that holds one message, and
// the public record that points to the Space.
type openMail struct {
	spaceType, delivery, declaration string
	// set is the published permission set. Without one, each permission is asked
	// for by its own name.
	set string
	// spaceKey is the key of the one Space that Comail opens. Empty means that each
	// member has their own.
	spaceKey string
	// files is the permission to upload the files of a message, if this session
	// uploads them.
	files string
	// maxRequest holds the largest record that is not a file.
	maxRequest int64
}

var (
	atmosphereMail = openMail{spaceType: incoming.SpaceType, delivery: incoming.DeliveryCollection, declaration: incoming.DeclarationCollection,
		set: AtmosphereMailScope, spaceKey: incoming.SpaceKey, maxRequest: maxAtmosphereMailRequest}
	// atmailBridge has the names of Paul Frazee's proposal. Only its author can
	// publish a permission set for them.
	atmailBridge = openMail{spaceType: atmail.MailboxSpaceType, delivery: atmail.DeliveryCollection, declaration: atmail.DeclarationCollection,
		files: "blob:*/*", maxRequest: maxAtmailRecordRequest}
)

// openMailOf returns nil for a grant that is not one of these.
func openMailOf(profile grantProfile) *openMail {
	switch profile {
	case grantAtmosphereMail:
		return &atmosphereMail
	case grantAtmailBridge:
		return &atmailBridge
	}
	return nil
}

// NewAtmosphereMail creates the manager for the separate permission of a member
// who joined. It has its own session, which ends when they leave.
func NewAtmosphereMail(cfg Config, store oauth.ClientAuthStore) (*Manager, error) {
	cfg.SpaceKey = incoming.SpaceKey
	return newManager(cfg, store, grantAtmosphereMail)
}

// NewAtmailBridge creates the manager for the permission of a member who also
// takes mail from apps that use Paul Frazee's proposal. It has its own session too.
func NewAtmailBridge(cfg Config, store oauth.ClientAuthStore) (*Manager, error) {
	cfg.SpaceKey = incoming.SpaceKey // Each request names the member's own key.
	return newManager(cfg, store, grantAtmailBridge)
}

// AtmailBridgeScopes is what the consent page asks for.
func AtmailBridgeScopes() []string { return atmailBridge.requestScopes() }

// InSpace makes the session of a member whose Space has a key of its own ask for
// that Space.
func (d *SessionDoer) InSpace(key string) *SessionDoer {
	if d != nil && d.profile == grantAtmailBridge {
		d.spaceKey = key
	}
	return d
}

// requestScopes are the same for each member, because the metadata of the app
// lists them.
func (m openMail) requestScopes() []string {
	if m.set != "" {
		return []string{"atproto", m.set}
	}
	return m.scopes("self")
}

// grants are the member's own Spaces of this type, and what they left in the
// Spaces of other people. Writes always go to the member's own repository.
func (m openMail) grants(actor string) (own, others spaceGrant) {
	own = spaceGrant{spaceType: m.spaceType, authority: actor, skey: "*", collection: []string{m.delivery},
		action: []string{"read"}, manage: []string{"create", "update"}}
	others = spaceGrant{spaceType: m.spaceType, authority: "*", skey: "*", collection: []string{m.delivery},
		action: []string{"read_self", "create", "delete"}}
	return own, others
}

func (m openMail) scopes(actor string) []string {
	own, others := m.grants(actor)
	scopes := []string{"atproto", formatSpaceGrant(own), formatSpaceGrant(others), "repo:" + m.declaration}
	if m.files != "" {
		scopes = append(scopes, m.files)
	}
	return scopes
}

// normalize writes what the member allowed in one form. Hosts leave out defaults,
// write the member's own authority as self, split a Space grant, or only repeat the
// name of the set. Anything else stays as it is, so that the exact check refuses it.
func (m openMail) normalize(scopes []string, actor string) []string {
	own, others := m.grants(actor)
	named := false
	var spaces []spaceGrant
	var result []string
	for _, scope := range scopes {
		switch {
		case m.set != "" && scope == m.set:
			named = true
		case namesSpace(scope, m.spaceType):
			grant, err := parseSpaceGrantAuthority(bindSpaceGrant(scope, m.spaceType, actor), true)
			if err != nil {
				return scopes
			}
			spaces = append(spaces, grant)
		case m.allowsDeclaration(scope):
			result = append(result, "repo:"+m.declaration)
		default:
			result = append(result, scope)
		}
	}
	if named && len(spaces) == 0 && slices.Equal(result, []string{"atproto"}) {
		return m.scopes(actor)
	}
	for _, grant := range joinDropbatGrants(spaces) {
		for _, want := range []spaceGrant{own, others} {
			if sameDropbatGrant(grant, want) {
				grant = want
			}
		}
		result = append(result, formatSpaceGrant(grant))
	}
	return result
}

func (m openMail) allowsDeclaration(scope string) bool {
	position, query, asked := strings.Cut(scope, "?")
	if position != "repo:"+m.declaration {
		return false
	}
	actions, err := url.ParseQuery(query)
	// Without actions, a record scope means all of them.
	return !asked || err == nil && len(actions) == 1 && sameStringSet(actions["action"], []string{"create", "update", "delete"})
}

// validate accepts exactly what the consent page asked for, for this member.
func (m openMail) validate(scopes []string, actor string) error {
	if !sameStringSet(m.normalize(scopes, actor), m.scopes(actor)) {
		return repository.ErrUnauthorized
	}
	return nil
}

// validRequest accepts only requests for the member's own Space of this type,
// their own deliveries and the files of those, and their one public record.
func (m openMail) validRequest(request *http.Request, endpoint, actor string) bool {
	switch endpoint {
	case delegationEndpoint, "com.atproto.space.getSpace", "com.atproto.memberspace.listMembers":
		space := request.URL.Query().Get("space")
		return m.ownSpace(space, actor) && validSpaceRequest(request, endpoint, actor, space[strings.LastIndex(space, "/")+1:], m.spaceType, nil, false, false)
	}
	if request.URL.User != nil || request.URL.RawPath != "" || request.URL.Fragment != "" || request.URL.Opaque != "" || request.URL.ForceQuery {
		return false
	}
	if endpoint == "com.atproto.space.getRecord" {
		query, err := url.ParseQuery(request.URL.RawQuery)
		if err != nil || request.Method != http.MethodGet || request.Body != nil && request.Body != http.NoBody || len(query) != 4 {
			return false
		}
		for _, name := range []string{"space", "repo", "collection", "rkey"} {
			if len(query[name]) != 1 {
				return false
			}
		}
		return query.Get("repo") == actor && query.Get("collection") == m.delivery && validRecordKey(query.Get("rkey")) && m.validSpace(query.Get("space"))
	}
	if m.files != "" && endpoint == "com.atproto.repo.uploadBlob" {
		return request.Method == http.MethodPost && request.URL.RawQuery == "" && request.Body != nil &&
			request.ContentLength > 0 && request.ContentLength <= mailbox.MaxRawMessageBytes
	}
	if request.Method != http.MethodPost || request.URL.RawQuery != "" || request.Body == nil || request.Header.Get("Content-Type") != "application/json" {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(request.Body, m.maxRequest+1))
	_ = request.Body.Close()
	if err != nil || int64(len(data)) > m.maxRequest {
		return false
	}
	// Send exactly the bytes that this check read.
	request.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
	request.Body, _ = request.GetBody()
	request.ContentLength = int64(len(data))
	request.TransferEncoding = nil
	fields, ok := personalRequestFields(data)
	return ok && m.validWrite(fields, endpoint, actor)
}

func (m openMail) validWrite(fields map[string]json.RawMessage, endpoint, actor string) bool {
	declaration := personalStringField(fields, "repo", actor) && personalStringField(fields, "collection", m.declaration) && personalStringField(fields, "rkey", "self")
	switch endpoint {
	case "com.atproto.space.createSpace":
		var key string
		return len(fields) == 3 && personalStringField(fields, "spaceType", m.spaceType) && json.Unmarshal(fields["skey"], &key) == nil &&
			m.ownKey(key) && validIncomingPolicy(fields["policy"], true)
	case "com.atproto.space.updateSpace":
		var space string
		return len(fields) == 2 && json.Unmarshal(fields["space"], &space) == nil && m.ownSpace(space, actor) &&
			(validIncomingPolicy(fields["policy"], true) || validIncomingPolicy(fields["policy"], false))
	case "com.atproto.repo.putRecord":
		return len(fields) == 4 && declaration && json.Valid(fields["record"])
	case "com.atproto.repo.deleteRecord":
		return len(fields) == 3 && declaration
	case "com.atproto.space.createRecord":
		var space, key string
		return len(fields) == 6 && json.Unmarshal(fields["space"], &space) == nil && json.Unmarshal(fields["rkey"], &key) == nil &&
			m.validSpace(space) && validRecordKey(key) && personalStringField(fields, "repo", actor) &&
			personalStringField(fields, "collection", m.delivery) && bytes.Equal(fields["validate"], []byte("false")) && json.Valid(fields["record"])
	}
	return false
}

// validIncomingPolicy accepts a Space that only its owner can read.
func validIncomingPolicy(raw json.RawMessage, open bool) bool {
	policy, ok := personalRequestFields(raw)
	want := []byte("false")
	if open {
		want = []byte("true")
	}
	return ok && len(policy) == 3 && personalStringField(policy, "$type", "com.atproto.memberspace.policy") &&
		bytes.Equal(policy["publicRead"], []byte("false")) && bytes.Equal(policy["publicWrite"], want)
}

func (m openMail) ownKey(key string) bool {
	return validRecordKey(key) && (m.spaceKey == "" || key == m.spaceKey)
}

func (m openMail) ownSpace(space, actor string) bool {
	key, own := strings.CutPrefix(space, "at:space/"+actor+"/"+m.spaceType+"/")
	return own && m.ownKey(key)
}

// validSpace accepts a Space of this type of any account, as hosts write it.
func (m openMail) validSpace(space string) bool {
	parts := strings.Split(space, "/")
	if len(parts) != 4 || parts[0] != "at:space" || parts[2] != m.spaceType || spaceuri.Wire(spaceuri.Internal(space)) != space {
		return false
	}
	_, err := syntax.ParseDID(parts[1])
	return err == nil && validRecordKey(parts[3])
}
