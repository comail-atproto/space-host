package main

import (
	"context"
	"fmt"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

// freshRepoSource bypasses the DID cache: cleanup must not rest on a
// document read before the member moved.
type freshRepoSource struct {
	officialspaces.RepoSourceResolver
}

func (r freshRepoSource) ResolveRepoSource(ctx context.Context, did syntax.DID, _ bool) (string, atcrypto.PublicKey, error) {
	return r.RepoSourceResolver.ResolveRepoSource(ctx, did, true)
}

// movedSessionKeeper keeps a session that failed validation unless the
// member's DID document confirms they are still on the stored PDS. A cached
// "moved" answer or a lookup error keeps it with no network request; only a
// cached "same PDS" answer, which would allow cleanup, is confirmed fresh.
func movedSessionKeeper(resolver officialspaces.RepoSourceResolver) func(context.Context, string, string) bool {
	fresh := freshRepoSource{resolver}
	return func(ctx context.Context, did, origin string) bool {
		if officialspaces.CheckRepoOrigin(ctx, resolver, did, origin) != nil {
			return true
		}
		return officialspaces.CheckRepoOrigin(ctx, fresh, did, origin) != nil
	}
}

// brokerIPResolver is nil in production, which uses the system resolver.
var brokerIPResolver oauthclient.IPResolver

// newBrokerResolver builds the broker's DID resolver and installs the
// moved-session check with it, so the broker cannot have one without the other.
func newBrokerResolver(configured config) (*spacecredential.DIDSigningKeyResolver, error) {
	var resolver *spacecredential.DIDSigningKeyResolver
	var err error
	if configured.PrivateFixture != nil {
		resolver, err = spacecredential.NewPrivateFixtureSigningKeyResolver(configured.PrivateFixture)
		if err != nil {
			return nil, fmt.Errorf("configure fixture DID resolver: %w", err)
		}
	} else if !configured.AllowEmptyAccounts || configured.Calendar != nil || configured.Contacts != nil || configured.Files != nil {
		resolver, err = spacecredential.NewDIDSigningKeyResolverWithResolver(configured.PLCOrigin, false, brokerIPResolver)
		if err != nil {
			return nil, fmt.Errorf("configure DID resolver: %w", err)
		}
	}
	if resolver != nil {
		oauthclient.KeepSessionsOfMovedAccounts(movedSessionKeeper(resolver))
	}
	return resolver, nil
}
