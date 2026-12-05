package main

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/oauthclient"
)

type keeperResolver struct {
	cached, fresh string
	err           error
	forced        []bool
}

func (r *keeperResolver) ResolveRepoSource(_ context.Context, _ syntax.DID, force bool) (string, atcrypto.PublicKey, error) {
	r.forced = append(r.forced, force)
	if force {
		return r.fresh, nil, r.err
	}
	return r.cached, nil, r.err
}

func TestMovedSessionKeeperKeepsUnlessTheSamePDSIsConfirmed(t *testing.T) {
	const did, origin = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "https://pds.example"
	for _, tc := range []struct {
		name          string
		cached, fresh string
		err           error
		keep          bool
		lookups       []bool // force flag of each lookup, in order
	}{
		{"cached moved: no network", "https://new-pds.example", "", nil, true, []bool{false}},
		{"lookup error: no network", "", "", errors.New("plc down"), true, []bool{false}},
		{"same PDS confirmed fresh", origin + "/", origin, nil, false, []bool{false, true}},
		{"stale cached same PDS", origin, "https://new-pds.example", nil, true, []bool{false, true}},
	} {
		resolver := &keeperResolver{cached: tc.cached, fresh: tc.fresh, err: tc.err}
		if got := movedSessionKeeper(resolver)(t.Context(), did, origin); got != tc.keep {
			t.Errorf("%s: keep = %v, want %v", tc.name, got, tc.keep)
		}
		if !slices.Equal(resolver.forced, tc.lookups) {
			t.Errorf("%s: lookups = %v, want %v", tc.name, resolver.forced, tc.lookups)
		}
	}
}

func TestBrokerResolverInstallsTheMovedSessionCheck(t *testing.T) {
	oauthclient.KeepSessionsOfMovedAccounts(nil)
	brokerIPResolver = testIPResolver{}
	t.Cleanup(func() { oauthclient.KeepSessionsOfMovedAccounts(nil); brokerIPResolver = nil })
	resolver, err := newBrokerResolver(validTestConfig())
	if err != nil || resolver == nil {
		t.Fatalf("production-shaped config: resolver=%v err=%v", resolver, err)
	}
	if !oauthclient.MovedAccountCheckInstalled() {
		t.Fatal("the broker built its DID resolver without the moved-session check")
	}
}
