package dropbat

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"slices"

	"github.com/comail-atproto/space-host/internal/spaceuri"
)

const maxVersionBytes = 64 << 10

// Version changes when the member's drive may have changed. It costs two or three
// small requests, where List reads every record. It does not see new content in a
// file that is already shared, because each shared file has a Space of its own.
func (r Reader) Version(ctx context.Context, private Doer, changes bool) (string, error) {
	var parts []string
	for _, repo := range []struct {
		endpoint string
		doer     Doer
		query    url.Values
	}{
		{"com.atproto.space.getLatestCommit", private, url.Values{"space": {spaceuri.Wire(SpaceURI(r.DID))}, "repo": {r.DID}}},
		{"com.atproto.sync.getLatestCommit", r.publicDoer(), url.Values{"did": {r.DID}}},
	} {
		data, err := r.get(ctx, repo.doer, repo.endpoint, repo.query, maxVersionBytes)
		if errors.Is(err, errNoRepo) {
			parts = append(parts, "")
			continue
		}
		if err != nil {
			return "", err
		}
		var output struct {
			Rev    string `json:"rev"`
			Commit struct {
				Rev string `json:"rev"`
			} `json:"commit"`
		}
		if json.Unmarshal(data, &output) != nil || output.Rev+output.Commit.Rev == "" {
			return "", ErrUnavailable
		}
		parts = append(parts, output.Rev+output.Commit.Rev)
	}
	if changes && private.MayChange() {
		shared, err := r.sharedSpaces(ctx, private)
		if err != nil && !errors.Is(err, errNoRepo) {
			return "", err
		}
		slices.Sort(shared)
		parts = append(parts, shared...)
	}
	encoded, err := json.Marshal(parts)
	if err != nil {
		return "", ErrUnavailable
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}
