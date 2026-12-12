package oauthclient

import (
	"strings"

	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/repository"
)

var atmailStoreCollections = []string{
	atmail.MailCollection,
	atmail.StateCollection,
	atmail.RetentionCollection,
}

// AtmailScopes is separate from Inbox login consent. Space writes apply only
// to the authenticated member's repository, even with authority=*.
// read_self on authority=* lets a sender inspect only its own delivery record
// when reconciling an ambiguous create; it cannot read any other account's repo.
// The PDS repo scope cannot restrict the declaration grant to rkey self.
func AtmailScopes(actorDID, spaceKey string) ([]string, error) {
	did, key, err := parseSteadyTarget(actorDID, spaceKey)
	if err != nil {
		return nil, err
	}
	// An explicit collection avoids PDS expansion through the draft Lexicon.
	// Space reads and management do not depend on collections.
	mailbox := spaceGrant{spaceType: atmail.MailboxSpaceType, authority: did.String(), skey: key.String(), collection: []string{atmail.DeliveryCollection},
		action: []string{"read"}, manage: []string{"create", "update", "delete"}}
	delivery := spaceGrant{spaceType: atmail.MailboxSpaceType, authority: "*", skey: "*",
		collection: []string{atmail.DeliveryCollection}, action: []string{"read_self", "create", "delete"}}
	store := spaceGrant{spaceType: atmail.StoreSpaceType, authority: did.String(), skey: key.String(),
		collection: atmailStoreCollections, action: []string{"read", "create", "update"}, manage: []string{"create", "update", "delete"}}
	// Repo scopes default to create, update and delete.
	return []string{"atproto", formatSpaceGrant(mailbox), formatSpaceGrant(delivery), formatSpaceGrant(store), "repo:" + atmail.DeclarationCollection}, nil
}

func ValidateAtmailGrant(scopes []string, actorDID, spaceKey string) error {
	want, err := AtmailScopes(actorDID, spaceKey)
	if err != nil {
		return err
	}
	if len(scopes) != len(want) {
		return repository.ErrUnauthorized
	}
	identity, declarations, mailboxes, deliveries, stores := 0, 0, 0, 0, 0
	for _, scope := range scopes {
		switch scope {
		case "atproto":
			identity++
		case "repo:" + atmail.DeclarationCollection:
			declarations++
		default:
			if !strings.HasPrefix(scope, "space:") {
				return repository.ErrUnauthorized
			}
			grant, err := parseSpaceGrantAuthority(scope, true)
			if err != nil {
				return repository.ErrUnauthorized
			}
			switch grant.spaceType {
			case atmail.MailboxSpaceType:
				if grant.authority == actorDID && grant.skey == spaceKey && sameStringSet(grant.collection, []string{atmail.DeliveryCollection}) &&
					sameStringSet(grant.action, []string{"read"}) && sameStringSet(grant.manage, []string{"create", "update", "delete"}) {
					mailboxes++
				} else if grant.authority == "*" && grant.skey == "*" && sameStringSet(grant.collection, []string{atmail.DeliveryCollection}) &&
					sameStringSet(grant.action, []string{"read_self", "create", "delete"}) && len(grant.manage) == 0 {
					deliveries++
				} else {
					return repository.ErrUnauthorized
				}
			case atmail.StoreSpaceType:
				if grant.authority == actorDID && grant.skey == spaceKey && sameStringSet(grant.collection, atmailStoreCollections) &&
					sameStringSet(grant.action, []string{"read", "create", "update"}) && sameStringSet(grant.manage, []string{"create", "update", "delete"}) {
					stores++
				} else {
					return repository.ErrUnauthorized
				}
			default:
				return repository.ErrUnauthorized
			}
		}
	}
	if identity != 1 || declarations != 1 || mailboxes != 1 || deliveries != 1 || stores != 1 {
		return repository.ErrUnauthorized
	}
	return nil
}
