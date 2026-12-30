package oauthclient

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/settings"
)

const maxSpaceScopeBytes = 4096

var appendOnlyMailboxCollections = []string{
	mailbox.FolderOperationCollection,
	mailbox.FolderRevisionCollection,
	mailbox.MessageCollection,
	mailbox.MessageStateOperationCollection,
	mailbox.MessageStateRevisionCollection,
	mailbox.SubmissionIntentCollection,
	mailbox.SubmissionAttemptCollection,
	mailbox.SubmissionResultCollection,
	mailbox.IMAPIdentityCollection,
}

var legacyMailboxCollections = appendOnlyMailboxCollections[:5]
var submissionMailboxCollections = appendOnlyMailboxCollections[:8]

type spaceGrant struct {
	spaceType  string
	authority  string
	skey       string
	collection []string
	action     []string
	manage     []string
}

// MailboxScopes returns the steady-state, append-only grant for one exact
// member mailbox. It intentionally excludes space management and all mutation
// verbs other than record creation.
func MailboxScopes(authorityDID, spaceKey string) ([]string, error) {
	did, rkey, err := parseSteadyTarget(authorityDID, spaceKey)
	if err != nil {
		return nil, err
	}
	// The pinned getDelegationToken handler requires read; read_self cannot
	// mint the whole-space credential needed for provider synchronization.
	// Exact authority and skey binding contain that unavoidable breadth.
	grant := spaceGrant{
		spaceType:  mailbox.MailboxSpaceType,
		authority:  did.String(),
		skey:       rkey.String(),
		collection: appendOnlyMailboxCollections,
		action:     []string{"read", "create"},
	}
	return []string{"atproto", "blob:" + mailbox.MessageMIMEType, formatSpaceGrant(grant)}, nil
}

// MailboxLoginScopes authorizes sign-in, creation of the exact private mailbox,
// and its append-only data access in one consent. The durable grant retains
// create-only management for this key; it cannot change members or delete it.
func MailboxLoginScopes(authorityDID, spaceKey string) ([]string, error) {
	scopes, err := MailboxScopes(authorityDID, spaceKey)
	if err != nil {
		return nil, err
	}
	scopes[2] += "&manage=create"
	return scopes, nil
}

func ValidateMailboxLoginGrant(granted []string, authorityDID, spaceKey string) error {
	return validateMailboxGrant(granted, authorityDID, spaceKey, []string{"create"})
}

// ProvisioningScopes returns a separate one-time grant used only to create and
// verify a predetermined mailbox key. Whole-space read is required because
// some providers authorize the space declaration itself as a host read rather
// than a repo-local read. The exact authority and skey keep that temporary
// breadth bounded. Callers must revoke this session after verification and
// reauthorize with MailboxScopes.
func ProvisioningScopes(authorityDID, spaceKey string) ([]string, error) {
	did, rkey, err := parseSteadyTarget(authorityDID, spaceKey)
	if err != nil {
		return nil, err
	}
	grant := spaceGrant{
		spaceType:  mailbox.MailboxSpaceType,
		authority:  did.String(),
		skey:       rkey.String(),
		collection: appendOnlyMailboxCollections,
		action:     []string{"read"},
		manage:     []string{"create"},
	}
	return []string{"atproto", formatSpaceGrant(grant)}, nil
}

// ValidateSteadyGrant accepts the exact current or preceding mailbox grants.
// Older grants keep their existing mail access until the user signs in again.
func ValidateSteadyGrant(granted []string, authorityDID, spaceKey string) error {
	return validateMailboxGrant(granted, authorityDID, spaceKey, nil)
}

// SubmissionCollectionsGranted reports whether an exact mailbox grant includes
// the submission intent collection used by the durable send journal.
func SubmissionCollectionsGranted(granted []string, authorityDID, spaceKey string) bool {
	return mailboxCollectionGranted(granted, authorityDID, spaceKey, mailbox.SubmissionIntentCollection)
}

// IMAPCollectionsGranted requires the exact mailbox grant with IMAP identities.
func IMAPCollectionsGranted(granted []string, authorityDID, spaceKey string) bool {
	return mailboxCollectionGranted(granted, authorityDID, spaceKey, mailbox.IMAPIdentityCollection)
}

func mailboxCollectionGranted(granted []string, authorityDID, spaceKey, collection string) bool {
	if ValidateSteadyGrant(granted, authorityDID, spaceKey) != nil && ValidateMailboxLoginGrant(granted, authorityDID, spaceKey) != nil {
		return false
	}
	for _, scope := range granted {
		if strings.HasPrefix(scope, "space:") {
			parsed, err := parseSpaceGrant(scope)
			return err == nil && slices.Contains(parsed.collection, collection)
		}
	}
	return false
}

func validateMailboxGrant(granted []string, authorityDID, spaceKey string, management []string) error {
	did, rkey, err := parseSteadyTarget(authorityDID, spaceKey)
	if err != nil {
		return err
	}
	if len(granted) != 3 {
		return fmt.Errorf("oauthclient: OAuth grant must contain exactly three scopes (%s)", redactedGrantShape(granted))
	}
	var atprotoCount, blobCount, spaceCount int
	for _, scope := range granted {
		switch {
		case scope == "atproto":
			atprotoCount++
		case scope == "blob:"+mailbox.MessageMIMEType:
			blobCount++
		case strings.HasPrefix(scope, "space:"):
			spaceCount++
			parsed, err := parseSpaceGrant(scope)
			if err != nil {
				return err
			}
			if parsed.spaceType != mailbox.MailboxSpaceType || parsed.authority != did.String() || parsed.skey != rkey.String() {
				return errors.New("oauthclient: OAuth space grant target mismatch")
			}
			if !sameStringSet(parsed.collection, appendOnlyMailboxCollections) && !sameStringSet(parsed.collection, submissionMailboxCollections) && !sameStringSet(parsed.collection, legacyMailboxCollections) {
				return errors.New("oauthclient: OAuth space grant collection mismatch")
			}
			if !sameStringSet(parsed.action, []string{"read", "create"}) || !sameStringSet(parsed.manage, management) {
				return errors.New("oauthclient: OAuth space grant is missing or widens append-only actions")
			}
		default:
			return errors.New("oauthclient: OAuth grant contained an unexpected scope")
		}
	}
	if atprotoCount != 1 || blobCount != 1 || spaceCount != 1 {
		return errors.New("oauthclient: OAuth grant omitted or duplicated a required scope")
	}
	return nil
}

// ValidateProvisioningGrant ensures the isolated one-time session can create
// and verify only the predetermined mailbox key, with no record/blob writes
// or member-management authority.
func ValidateProvisioningGrant(granted []string, authorityDID, spaceKey string) error {
	did, rkey, err := parseSteadyTarget(authorityDID, spaceKey)
	if err != nil {
		return err
	}
	if len(granted) != 2 {
		return fmt.Errorf("oauthclient: provisioning grant must contain exactly two scopes (%s)", redactedGrantShape(granted))
	}
	var atprotoCount, spaceCount int
	for _, scope := range granted {
		switch {
		case scope == "atproto":
			atprotoCount++
		case strings.HasPrefix(scope, "space:"):
			spaceCount++
			parsed, err := parseSpaceGrant(scope)
			if err != nil {
				return err
			}
			if parsed.spaceType != mailbox.MailboxSpaceType || parsed.authority != did.String() || parsed.skey != rkey.String() {
				return errors.New("oauthclient: provisioning space grant target mismatch")
			}
			if !sameStringSet(parsed.collection, appendOnlyMailboxCollections) && !sameStringSet(parsed.collection, submissionMailboxCollections) && !sameStringSet(parsed.collection, legacyMailboxCollections) {
				return errors.New("oauthclient: provisioning grant collection mismatch")
			}
			if !sameStringSet(parsed.action, []string{"read"}) || !sameStringSet(parsed.manage, []string{"create"}) {
				return errors.New("oauthclient: provisioning grant is missing or widens create-only management")
			}
		default:
			return errors.New("oauthclient: provisioning grant contained an unexpected scope")
		}
	}
	if atprotoCount != 1 || spaceCount != 1 {
		return errors.New("oauthclient: provisioning grant omitted or duplicated a required scope")
	}
	return nil
}

// GrantShapeError reports a rejected grant by scope counts and by the form of
// its Space grants. Neither holds account data, so callers may log them.
type GrantShapeError struct {
	Total, Atproto, Space, Blob, Other int
	// Forms says how the host wrote each Space grant, in fixed words only.
	Forms []string
	err   error
}

// spaceGrantForm describes a Space grant that Comail did not accept. It uses
// only words that Comail knows, so that nothing else from a host gets into a log.
func spaceGrantForm(scope string) string {
	position, query, _ := strings.Cut(scope, "?")
	kind := strings.TrimPrefix(strings.TrimPrefix(position, "space"), ":")
	fields, err := url.ParseQuery(query)
	if err != nil {
		return "unreadable"
	}
	known := func(value string, words ...string) string {
		if slices.Contains(words, value) {
			return value
		}
		return "other"
	}
	authority := "none"
	if values := fields["authority"]; len(values) > 0 {
		authority = known(values[0], "self", "*")
		if strings.HasPrefix(values[0], "did:") {
			authority = "did"
		}
	}
	list := func(name string) string {
		words := []string{}
		for _, value := range fields[name] {
			words = append(words, known(value, "read_self", "read", "create", "update", "delete", "*"))
		}
		return strings.Join(words, "+")
	}
	unknown := 0
	for name := range fields {
		if !slices.Contains([]string{"authority", "skey", "collection", "action", "manage"}, name) {
			unknown++
		}
	}
	return fmt.Sprintf("%s,authority:%s,skey:%s,collections:%d,action:%s,manage:%s,unknown:%d",
		known(kind, append(appSpaceTypes("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"), mailbox.MailboxSpaceType, settings.SpaceType)...), authority, known(fields.Get("skey"), "primary", "*", ""), len(fields["collection"]), list("action"), list("manage"), unknown)
}

func newGrantShapeError(granted []string, err error) *GrantShapeError {
	shape := &GrantShapeError{Total: len(granted), err: err}
	for _, scope := range granted {
		switch {
		case scope == "atproto":
			shape.Atproto++
		case strings.HasPrefix(scope, "space:"):
			shape.Space++
			if len(shape.Forms) < 8 {
				shape.Forms = append(shape.Forms, spaceGrantForm(scope))
			}
		case strings.HasPrefix(scope, "blob:"):
			shape.Blob++
		default:
			shape.Other++
		}
	}
	return shape
}

func (e *GrantShapeError) Error() string {
	if e.err == nil {
		return "oauthclient: OAuth grant does not match the request"
	}
	return e.err.Error()
}

func (e *GrantShapeError) Unwrap() error { return e.err }

func redactedGrantShape(granted []string) string {
	shape := newGrantShapeError(granted, nil)
	return fmt.Sprintf(
		"got %d: atproto=%d space=%d blob=%d other=%d",
		shape.Total, shape.Atproto, shape.Space, shape.Blob, shape.Other,
	)
}

func parseSteadyTarget(authorityDID, spaceKey string) (syntax.DID, syntax.RecordKey, error) {
	did, err := syntax.ParseDID(authorityDID)
	if err != nil {
		return "", "", fmt.Errorf("oauthclient: parse exact DID: %w", err)
	}
	rkey, err := syntax.ParseRecordKey(spaceKey)
	if err != nil || spaceKey == "*" {
		if err == nil {
			err = errors.New("wildcard space key is not allowed")
		}
		return "", "", fmt.Errorf("oauthclient: parse exact space key: %w", err)
	}
	return did, rkey, nil
}

func formatSpaceGrant(grant spaceGrant) string {
	var builder strings.Builder
	builder.WriteString("space:")
	builder.WriteString(grant.spaceType)
	builder.WriteString("?authority=")
	builder.WriteString(grant.authority)
	builder.WriteString("&skey=")
	builder.WriteString(grant.skey)
	for _, collection := range grant.collection {
		builder.WriteString("&collection=")
		builder.WriteString(collection)
	}
	for _, action := range grant.action {
		builder.WriteString("&action=")
		builder.WriteString(action)
	}
	for _, manage := range grant.manage {
		builder.WriteString("&manage=")
		builder.WriteString(manage)
	}
	return builder.String()
}

func parseSpaceGrant(scope string) (spaceGrant, error) {
	return parseSpaceGrantAuthority(scope, false)
}

func parseSpaceGrantAuthority(scope string, allowWildcard bool) (spaceGrant, error) {
	if len(scope) == 0 || len(scope) > maxSpaceScopeBytes || strings.ContainsAny(scope, " \t\r\n") {
		return spaceGrant{}, errors.New("oauthclient: malformed OAuth space scope")
	}
	position, query, ok := strings.Cut(strings.TrimPrefix(scope, "space:"), "?")
	if !ok || position == "" || query == "" || strings.Contains(query, "?") {
		return spaceGrant{}, errors.New("oauthclient: malformed OAuth space scope")
	}
	spaceType, err := url.QueryUnescape(position)
	if err != nil {
		return spaceGrant{}, errors.New("oauthclient: malformed OAuth space type")
	}
	if _, err := syntax.ParseNSID(spaceType); err != nil {
		return spaceGrant{}, fmt.Errorf("oauthclient: parse OAuth space type: %w", err)
	}
	grant := spaceGrant{spaceType: spaceType}
	if allowWildcard {
		grant.skey = "*"
	}
	seenScalar := make(map[string]bool, 2)
	for _, field := range strings.Split(query, "&") {
		rawKey, rawValue, ok := strings.Cut(field, "=")
		if !ok || rawKey == "" || rawValue == "" {
			return spaceGrant{}, errors.New("oauthclient: malformed OAuth space parameter")
		}
		key, err := url.QueryUnescape(rawKey)
		if err != nil {
			return spaceGrant{}, errors.New("oauthclient: malformed OAuth space parameter name")
		}
		value, err := url.QueryUnescape(rawValue)
		if err != nil {
			return spaceGrant{}, errors.New("oauthclient: malformed OAuth space parameter value")
		}
		switch key {
		case "authority":
			if seenScalar[key] {
				return spaceGrant{}, errors.New("oauthclient: duplicate OAuth space authority")
			}
			seenScalar[key] = true
			if value != "*" || !allowWildcard {
				if _, err := syntax.ParseDID(value); err != nil {
					return spaceGrant{}, fmt.Errorf("oauthclient: parse OAuth space authority: %w", err)
				}
			}
			grant.authority = value
		case "skey":
			if seenScalar[key] {
				return spaceGrant{}, errors.New("oauthclient: duplicate OAuth space key")
			}
			seenScalar[key] = true
			if value != "*" {
				if _, err := syntax.ParseRecordKey(value); err != nil {
					return spaceGrant{}, fmt.Errorf("oauthclient: parse OAuth space key: %w", err)
				}
			}
			grant.skey = value
		case "collection":
			if _, err := syntax.ParseNSID(value); err != nil {
				return spaceGrant{}, fmt.Errorf("oauthclient: parse OAuth space collection: %w", err)
			}
			grant.collection = append(grant.collection, value)
		case "action":
			if !slices.Contains([]string{"read_self", "read", "create", "update", "delete"}, value) {
				return spaceGrant{}, errors.New("oauthclient: unknown OAuth space action")
			}
			grant.action = append(grant.action, value)
		case "manage":
			if !slices.Contains([]string{"create", "update", "delete"}, value) {
				return spaceGrant{}, errors.New("oauthclient: unknown OAuth space management operation")
			}
			grant.manage = append(grant.manage, value)
		default:
			return spaceGrant{}, errors.New("oauthclient: unknown OAuth space parameter")
		}
	}
	if grant.authority == "" || grant.skey == "" {
		return spaceGrant{}, errors.New("oauthclient: OAuth space grant omitted an exact target")
	}
	return grant, nil
}

// joinSplitSpaceGrants restores the form this package requests. Group hosts
// return record access and management of one Space as two scopes, and leave out
// the authority when it is subject, the account that signed in. Any other
// difference stays in place for exact validation to refuse.
func joinSplitSpaceGrants(scopes []string, subject string) []string {
	parse := func(scope string) (spaceGrant, error) {
		if position, query, ok := strings.Cut(scope, "?"); ok && !strings.Contains(query, "authority=") {
			scope = position + "?authority=" + subject + "&" + query
		}
		return parseSpaceGrant(scope)
	}
	joined := slices.Clone(scopes)
	for i := 0; i < len(joined); i++ {
		records, err := parse(joined[i])
		if err != nil || len(records.collection) == 0 || len(records.manage) != 0 {
			continue
		}
		for j, scope := range joined {
			management, err := parse(scope)
			if err != nil || len(management.collection) != 0 || len(management.manage) == 0 ||
				management.spaceType != records.spaceType || management.authority != records.authority || management.skey != records.skey ||
				slices.ContainsFunc(management.action, func(action string) bool { return !slices.Contains(records.action, action) }) {
				continue
			}
			records.manage = management.manage
			joined[i] = formatSpaceGrant(records)
			joined = slices.Delete(joined, j, j+1)
			if j < i {
				i--
			}
			break
		}
	}
	return joined
}

func sameStringSet(actual, expected []string) bool {
	if len(actual) != len(expected) {
		return false
	}
	seen := make(map[string]struct{}, len(actual))
	for _, value := range actual {
		if _, duplicate := seen[value]; duplicate {
			return false
		}
		seen[value] = struct{}{}
	}
	for _, value := range expected {
		if _, ok := seen[value]; !ok {
			return false
		}
	}
	return true
}
