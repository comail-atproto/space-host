package atmailapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

type Client struct {
	origin, actor string
	resolver      spacecredential.RepoSigningKeyResolver
	writer        spaceprovision.Doer
	client        func(string) (*http.Client, string, error)
}

func NewClient(origin, actor string, resolver spacecredential.RepoSigningKeyResolver, network oauthclient.IPResolver, allowHTTP bool, writer spaceprovision.Doer) (*Client, error) {
	if _, err := syntax.ParseDID(actor); err != nil || resolver == nil || writer == nil {
		return nil, ErrUnavailable
	}
	_, clean, err := oauthclient.NewPinnedHTTPClientWithResolver(origin, allowHTTP, network)
	if err != nil || clean != origin {
		return nil, ErrUnavailable
	}
	return &Client{origin: origin, actor: actor, resolver: resolver, writer: writer, client: func(origin string) (*http.Client, string, error) {
		return oauthclient.NewPinnedHTTPClientWithResolver(origin, allowHTTP, network)
	}}, nil
}
func (c *Client) Discover(ctx context.Context, did string) (Destination, error) {
	parsed, err := syntax.ParseDID(did)
	if err != nil {
		return Destination{}, ErrUnavailable
	}
	origin, _, err := c.resolver.ResolveRepoSource(ctx, parsed, true)
	if err != nil {
		return Destination{}, ErrUnavailable
	}
	client, origin, err := c.client(origin)
	if err != nil {
		return Destination{}, ErrUnavailable
	}
	query := url.Values{"repo": {did}, "collection": {atmail.DeclarationCollection}, "rkey": {"self"}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/xrpc/com.atproto.repo.getRecord?"+query.Encode(), nil)
	if err != nil {
		return Destination{}, ErrUnavailable
	}
	response, err := client.Do(request)
	if err != nil || response == nil || response.Body == nil {
		return Destination{}, ErrUnavailable
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 64*1024+1))
	if err != nil || len(raw) > 64*1024 {
		return Destination{}, ErrUnavailable
	}
	if response.StatusCode != 200 {
		var failure struct{ Error string }
		if response.StatusCode == 400 && json.Unmarshal(raw, &failure) == nil && failure.Error == "RecordNotFound" {
			return Destination{}, ErrNoDeclaration
		}
		return Destination{}, ErrUnavailable
	}
	var output struct {
		URI   string `json:"uri"`
		CID   string `json:"cid"`
		Value struct {
			Type     string                     `json:"$type"`
			Versions []int                      `json:"versions"`
			Mailbox  string                     `json:"mailbox"`
			Limits   map[string]json.RawMessage `json:"limits"`
		} `json:"value"`
	}
	if json.Unmarshal(raw, &output) != nil || output.URI != "at://"+did+"/"+atmail.DeclarationCollection+"/self" || output.Value.Type != atmail.DeclarationCollection {
		return Destination{}, ErrBadDeclaration
	}
	if _, err := syntax.ParseCID(output.CID); err != nil {
		return Destination{}, ErrBadDeclaration
	}
	owner, err := spacecredential.ParseAtmailSpaceURI(spaceuri.Internal(output.Value.Mailbox))
	if err != nil || owner != did || output.Value.Mailbox != spaceuri.Wire(spaceuri.Internal(output.Value.Mailbox)) {
		return Destination{}, ErrBadDeclaration
	}
	seen := map[int]bool{}
	for _, v := range output.Value.Versions {
		if v < 1 || seen[v] {
			return Destination{}, ErrBadDeclaration
		}
		seen[v] = true
	}
	if len(seen) == 0 {
		return Destination{}, ErrBadDeclaration
	}
	limits := atmail.Ceilings()
	for name, target := range map[string]*int64{"maxDeliveryBytes": &limits.DeliveryBytes, "maxAttachments": &limits.Attachments, "maxAttachmentBytes": &limits.AttachmentBytes, "maxTotalAttachmentBytes": &limits.TotalAttachmentBytes} {
		if raw, ok := output.Value.Limits[name]; ok {
			var v int64
			if json.Unmarshal(raw, &v) != nil || bytes.Equal(raw, []byte("null")) || v < 0 || v == 0 && name != "maxAttachments" {
				return Destination{}, ErrBadDeclaration
			}
			*target = min(*target, v)
		}
	}
	if !slices.Contains(output.Value.Versions, 1) {
		return Destination{}, ErrUnsupported
	}
	return Destination{SpaceURI: spaceuri.Internal(output.Value.Mailbox), Limits: limits}, nil
}
func (c *Client) Publish(ctx context.Context, space, key string, record json.RawMessage) (Receipt, error) {
	if _, err := spacecredential.ParseAtmailSpaceURI(space); err != nil {
		return Receipt{}, ErrUnavailable
	}
	if _, err := syntax.ParseRecordKey(key); err != nil {
		return Receipt{}, ErrUnavailable
	}
	value, err := atdata.UnmarshalJSON(record)
	if err != nil {
		return Receipt{}, ErrUnavailable
	}
	cid, _, err := atmail.CID(value)
	if err != nil {
		return Receipt{}, ErrUnavailable
	}
	body, err := json.Marshal(map[string]any{"space": spaceuri.Wire(space), "repo": c.actor, "collection": atmail.DeliveryCollection, "rkey": key, "record": record, "validate": false})
	if err != nil {
		return Receipt{}, ErrUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.origin+"/xrpc/com.atproto.space.createRecord", bytes.NewReader(body))
	if err != nil {
		return Receipt{}, ErrUnavailable
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := c.writer.Do(ctx, request, "com.atproto.space.createRecord")
	if err != nil {
		return Receipt{}, err
	}
	if response == nil || response.Body == nil {
		return Receipt{}, ErrUnavailable
	}
	defer response.Body.Close()
	var receipt Receipt
	raw, err := io.ReadAll(io.LimitReader(response.Body, 64*1024+1))
	// A create collision does not prove that the existing record has this value.
	// The create-only grant cannot read another authority's Space to reconcile it.
	if err != nil || len(raw) > 64*1024 || response.StatusCode != 200 || json.Unmarshal(raw, &receipt) != nil || receipt.URI != spaceuri.Wire(space)+"/"+c.actor+"/"+atmail.DeliveryCollection+"/"+key || receipt.CID != cid.String() {
		return Receipt{}, ErrUnavailable
	}
	return receipt, nil
}

// GetOwnDelivery checks the sender's own repository inside space for an
// existing delivery record matching expectedCID. Used to reconcile lost
// responses without creating duplicate deliveries.
func (c *Client) GetOwnDelivery(ctx context.Context, space, key, expectedCID string) (Receipt, bool, error) {
	if _, err := spacecredential.ParseAtmailSpaceURI(space); err != nil {
		return Receipt{}, false, ErrUnavailable
	}
	if _, err := syntax.ParseRecordKey(key); err != nil || key == "*" || expectedCID == "" {
		return Receipt{}, false, ErrUnavailable
	}
	wireSpace := spaceuri.Wire(space)
	query := url.Values{
		"space":      {wireSpace},
		"repo":       {c.actor},
		"collection": {atmail.DeliveryCollection},
		"rkey":       {key},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.origin+"/xrpc/com.atproto.space.getRecord?"+query.Encode(), nil)
	if err != nil {
		return Receipt{}, false, ErrUnavailable
	}
	response, err := c.writer.Do(ctx, request, "com.atproto.space.getRecord")
	if err != nil {
		return Receipt{}, false, err
	}
	if response == nil || response.Body == nil {
		return Receipt{}, false, ErrUnavailable
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20+1))
	if err != nil || len(raw) > 1<<20 {
		return Receipt{}, false, ErrUnavailable
	}
	if response.StatusCode != http.StatusOK {
		var failure struct{ Error string }
		if response.StatusCode == http.StatusBadRequest && json.Unmarshal(raw, &failure) == nil && (failure.Error == "RecordNotFound" || failure.Error == "RepoNotFound") {
			return Receipt{}, false, nil
		}
		return Receipt{}, false, ErrUnavailable
	}
	var output struct {
		URI   string          `json:"uri"`
		CID   string          `json:"cid"`
		Value json.RawMessage `json:"value"`
	}
	if json.Unmarshal(raw, &output) != nil || output.URI != wireSpace+"/"+c.actor+"/"+atmail.DeliveryCollection+"/"+key {
		return Receipt{}, false, ErrUnavailable
	}
	value, err := atdata.UnmarshalJSON(output.Value)
	if err != nil {
		return Receipt{}, false, ErrUnavailable
	}
	computedCID, _, err := atmail.CID(value)
	if err != nil || computedCID.String() != output.CID {
		return Receipt{}, false, ErrUnavailable
	}
	if output.CID != expectedCID {
		return Receipt{}, false, ErrConflict
	}
	return Receipt{URI: output.URI, CID: output.CID}, true, nil
}

// CommitPair atomically creates network.atmail.mail, network.atmail.state, and
// network.atmail.adapter.retention in the owner's private store Space.
func (c *Client) CommitPair(ctx context.Context, storeSpace string, pair atmail.PreparedPair) error {
	owner, err := spacecredential.ParseAtmailStoreSpaceURI(storeSpace)
	if err != nil || owner != c.actor || pair.RecordKey == "" {
		return ErrUnavailable
	}
	body, err := json.Marshal(map[string]any{
		"space":    spaceuri.Wire(storeSpace),
		"repo":     c.actor,
		"validate": false,
		"writes": []map[string]any{
			{
				"$type":      "com.atproto.space.applyWrites#create",
				"collection": atmail.MailCollection,
				"rkey":       pair.RecordKey,
				"value":      pair.Mail,
			},
			{
				"$type":      "com.atproto.space.applyWrites#create",
				"collection": atmail.StateCollection,
				"rkey":       pair.RecordKey,
				"value":      pair.State,
			},
			{
				"$type":      "com.atproto.space.applyWrites#create",
				"collection": atmail.RetentionCollection,
				"rkey":       pair.RecordKey,
				"value":      pair.Retention,
			},
		},
	})
	if err != nil {
		return ErrUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.origin+"/xrpc/com.atproto.space.applyWrites", bytes.NewReader(body))
	if err != nil {
		return ErrUnavailable
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := c.writer.Do(ctx, request, "com.atproto.space.applyWrites")
	if err != nil {
		return err
	}
	if response == nil || response.Body == nil {
		return ErrUnavailable
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 64*1024+1))
	if err != nil || len(raw) > 64*1024 {
		return ErrUnavailable
	}
	if response.StatusCode == http.StatusOK {
		return nil
	}
	var failure struct{ Error string }
	if response.StatusCode == http.StatusBadRequest && json.Unmarshal(raw, &failure) == nil && failure.Error == "RecordAlreadyExists" {
		return ErrAlreadyExists
	}
	return ErrUnavailable
}
