package atmospheremail

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

const maxPublicRecord = 64 << 10

// Finder looks up where an account takes mail.
type Finder struct {
	Hosts spacecredential.RepoSigningKeyResolver
	// Client returns a client that reaches only this host, and its clean origin.
	Client func(origin string) (*http.Client, string, error)
}

// Find returns the incoming Space that an account names in its public record.
// It reports ErrNoMailbox when the account takes no mail this way.
func (f Finder) Find(ctx context.Context, account string) (string, error) {
	did, err := syntax.ParseDID(account)
	if err != nil {
		return "", ErrInvalid
	}
	origin, _, err := f.Hosts.ResolveRepoSource(ctx, did, true)
	if err != nil {
		return "", err
	}
	client, origin, err := f.Client(origin)
	if err != nil {
		return "", err
	}
	query := url.Values{"repo": {did.String()}, "collection": {incoming.DeclarationCollection}, "rkey": {"self"}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/xrpc/com.atproto.repo.getRecord?"+query.Encode(), nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("Cache-Control", "no-store")
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxPublicRecord+1))
	if err != nil {
		return "", err
	}
	var output struct {
		Error string `json:"error"`
		URI   string `json:"uri"`
		Value struct {
			Type    string `json:"$type"`
			Mailbox string `json:"mailbox"`
		} `json:"value"`
	}
	if len(data) > maxPublicRecord || json.Unmarshal(data, &output) != nil {
		return "", errors.New("atmospheremail: unreadable public record")
	}
	if response.StatusCode == http.StatusBadRequest && output.Error == "RecordNotFound" {
		return "", ErrNoMailbox
	}
	if response.StatusCode != http.StatusOK || output.URI != "at://"+did.String()+"/"+incoming.DeclarationCollection+"/self" {
		return "", errors.New("atmospheremail: public record is unavailable")
	}
	// A record without a mailbox only lets people find the account by handle.
	space := spaceuri.Internal(output.Value.Mailbox)
	owner, err := spacecredential.ParseIncomingSpaceURI(space)
	if err != nil || owner != did.String() || output.Value.Type != incoming.DeclarationCollection || spaceuri.Wire(space) != output.Value.Mailbox {
		return "", ErrNoMailbox
	}
	return space, nil
}
