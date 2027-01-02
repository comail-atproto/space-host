package spaceprovision

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

const (
	putRecordEndpoint    = "com.atproto.repo.putRecord"
	deleteRecordEndpoint = "com.atproto.repo.deleteRecord"
)

// EnsureAtmailDeclaration advertises only a verified owner-readable mailbox.
// Repeated puts use the same key and value, so the PDS confirms existing content.
// limits say what the member takes, if that is less than the protocol allows.
func (c *Client) EnsureAtmailDeclaration(ctx context.Context, limits *atmail.Limits) error {
	if c.spaceType != atmail.MailboxSpaceType {
		return repository.ErrTarget
	}
	if err := c.Verify(ctx); err != nil {
		return err
	}
	record := map[string]any{"$type": atmail.DeclarationCollection, "versions": []int{1}, "mailbox": spaceuri.Wire(c.spaceURI)}
	if limits != nil {
		record["limits"] = map[string]int64{"maxDeliveryBytes": limits.DeliveryBytes, "maxAttachments": limits.Attachments,
			"maxAttachmentBytes": limits.AttachmentBytes, "maxTotalAttachmentBytes": limits.TotalAttachmentBytes}
	}
	return c.putSelfRecord(ctx, atmail.DeclarationCollection, record)
}

// DisableAtmailMailbox closes the mailbox Space and removes its declaration.
func (c *Client) DisableAtmailMailbox(ctx context.Context) error {
	if c.spaceType != atmail.MailboxSpaceType {
		return repository.ErrTarget
	}
	return c.stopTakingMail(ctx, atmail.DeclarationCollection)
}

// CloseAtmailMailbox closes the mailbox Space and leaves the declaration, which can
// name the mailbox of another app. A Space that was never opened is closed too.
func (c *Client) CloseAtmailMailbox(ctx context.Context) error {
	if c.spaceType != atmail.MailboxSpaceType {
		return repository.ErrTarget
	}
	return c.closeSpace(ctx)
}

// RemoveAtmailDeclaration removes only the declaration.
func (c *Client) RemoveAtmailDeclaration(ctx context.Context) error {
	if c.spaceType != atmail.MailboxSpaceType {
		return repository.ErrTarget
	}
	return c.deleteSelfRecord(ctx, atmail.DeclarationCollection)
}

// DeclareIncoming names the member's incoming Space in their public record.
// Ensure opens the Space first.
func (c *Client) DeclareIncoming(ctx context.Context, now time.Time) error {
	if c.spaceType != incoming.SpaceType {
		return repository.ErrTarget
	}
	return c.putSelfRecord(ctx, incoming.DeclarationCollection, struct {
		Type      string `json:"$type"`
		CreatedAt string `json:"createdAt"`
		Mailbox   string `json:"mailbox"`
	}{incoming.DeclarationCollection, now.UTC().Format("2006-01-02T15:04:05.000Z"), spaceuri.Wire(c.spaceURI)})
}

// CloseIncoming closes the member's incoming Space to new mail and removes
// their public record. What other people left before stays readable.
func (c *Client) CloseIncoming(ctx context.Context) error {
	if c.spaceType != incoming.SpaceType {
		return repository.ErrTarget
	}
	return c.stopTakingMail(ctx, incoming.DeclarationCollection)
}

// stopTakingMail blocks future writes through the Space's own policy
// (publicWrite=false) and removes the public declaration. Removing the
// declaration alone would still allow writes from senders with a cached copy.
func (c *Client) stopTakingMail(ctx context.Context, declaration string) error {
	if err := c.closeSpace(ctx); err != nil {
		return err
	}
	return c.deleteSelfRecord(ctx, declaration)
}

func (c *Client) closeSpace(ctx context.Context) error {
	if err := c.updateWritePolicy(ctx, false); err != nil {
		if errors.Is(err, ErrSpaceNotFound) {
			return nil
		}
		return err
	}
	if err := c.verifyConfig(ctx, IsPrivateMembersPolicy); err != nil {
		return err
	}
	return c.verifyMembers(ctx)
}

// putSelfRecord writes one public record with the key self.
func (c *Client) putSelfRecord(ctx context.Context, collection string, record any) error {
	input := struct {
		Repo       string `json:"repo"`
		Collection string `json:"collection"`
		Key        string `json:"rkey"`
		Record     any    `json:"record"`
	}{Repo: c.did, Collection: collection, Key: "self", Record: record}
	response, err := c.request(ctx, http.MethodPost, putRecordEndpoint, nil, input)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return &StatusError{Step: "put_record", Status: response.StatusCode, Code: safeErrorName(decodeErrorCode(response.Body))}
	}
	var output struct {
		URI              string          `json:"uri"`
		CID              string          `json:"cid"`
		Commit           json.RawMessage `json:"commit"`
		ValidationStatus string          `json:"validationStatus"`
	}
	if err := decodeStrictBounded(response.Body, &output); err != nil {
		return err
	}
	if _, err := syntax.ParseCID(output.CID); err != nil || output.URI != "at://"+c.did+"/"+collection+"/self" {
		return repository.ErrTarget
	}
	return nil
}

func (c *Client) deleteSelfRecord(ctx context.Context, collection string) error {
	input := struct {
		Repo       string `json:"repo"`
		Collection string `json:"collection"`
		Key        string `json:"rkey"`
	}{Repo: c.did, Collection: collection, Key: "self"}
	response, err := c.request(ctx, http.MethodPost, deleteRecordEndpoint, nil, input)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		code := decodeErrorCode(response.Body)
		if response.StatusCode == http.StatusBadRequest && code == "RecordNotFound" {
			return nil
		}
		return &StatusError{Step: "delete_record", Status: response.StatusCode, Code: safeErrorName(code)}
	}
	return nil
}

func (c *Client) updateWritePolicy(ctx context.Context, publicWrite bool) error {
	if !c.takesMail() {
		return repository.ErrTarget
	}
	input := struct {
		Space  string         `json:"space"`
		Policy map[string]any `json:"policy"`
	}{
		Space: spaceuri.Wire(c.spaceURI),
		Policy: map[string]any{
			"$type":       memberListPolicyType,
			"publicRead":  false,
			"publicWrite": publicWrite,
		},
	}
	response, err := c.request(ctx, http.MethodPost, updateSpaceEndpoint, nil, input)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		code := decodeErrorCode(response.Body)
		if response.StatusCode == http.StatusBadRequest && code == "SpaceNotFound" {
			return ErrSpaceNotFound
		}
		return &StatusError{Step: "update", Status: response.StatusCode, Code: safeErrorName(code)}
	}
	return nil
}
