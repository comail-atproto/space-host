package spaceprovision

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

const (
	putRecordEndpoint    = "com.atproto.repo.putRecord"
	deleteRecordEndpoint = "com.atproto.repo.deleteRecord"
)

// EnsureAtmailDeclaration advertises only a verified owner-readable mailbox.
// Repeated puts use the same key and value, so the PDS confirms existing content.
func (c *Client) EnsureAtmailDeclaration(ctx context.Context) error {
	if c.spaceType != atmail.MailboxSpaceType {
		return repository.ErrTarget
	}
	if err := c.Verify(ctx); err != nil {
		return err
	}
	input := struct {
		Repo       string `json:"repo"`
		Collection string `json:"collection"`
		Key        string `json:"rkey"`
		Record     struct {
			Type     string `json:"$type"`
			Versions []int  `json:"versions"`
			Mailbox  string `json:"mailbox"`
		} `json:"record"`
	}{Repo: c.did, Collection: atmail.DeclarationCollection, Key: "self"}
	input.Record.Type = atmail.DeclarationCollection
	input.Record.Versions = []int{1}
	input.Record.Mailbox = spaceuri.Wire(c.spaceURI)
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
	if _, err := syntax.ParseCID(output.CID); err != nil || output.URI != "at://"+c.did+"/"+atmail.DeclarationCollection+"/self" {
		return repository.ErrTarget
	}
	return nil
}

// DisableAtmailMailbox blocks future writes through the mailbox Space's own
// policy (publicWrite=false) and removes the public declaration. Removing the
// declaration alone would still allow writes from senders with a cached copy.
func (c *Client) DisableAtmailMailbox(ctx context.Context) error {
	if c.spaceType != atmail.MailboxSpaceType {
		return repository.ErrTarget
	}
	if err := c.updateAtmailPolicy(ctx, false); err != nil {
		if !errors.Is(err, ErrSpaceNotFound) {
			return err
		}
	} else {
		if err := c.verifyConfig(ctx, IsPrivateMembersPolicy); err != nil {
			return err
		}
		if err := c.verifyMembers(ctx); err != nil {
			return err
		}
	}
	input := struct {
		Repo       string `json:"repo"`
		Collection string `json:"collection"`
		Key        string `json:"rkey"`
	}{Repo: c.did, Collection: atmail.DeclarationCollection, Key: "self"}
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

func (c *Client) updateAtmailPolicy(ctx context.Context, publicWrite bool) error {
	if c.spaceType != atmail.MailboxSpaceType {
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
