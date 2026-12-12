package calendarapi

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

type memberScopedDoer struct{}

func (memberScopedDoer) Do(context.Context, *http.Request, string) (*http.Response, error) {
	return nil, nil
}
func (memberScopedDoer) Close() {}

func TestMemberSourceExchangesOnlyAuthenticatedReads(t *testing.T) {
	target := officialspaces.Target{
		Origin: "https://member.example", RepoDID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb",
		SpaceURI: "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/space/email.atmos.calendarPrototype/shared",
		Epoch:    officialspaces.CalendarPinnedEpoch,
	}
	session := new(oauthclient.SessionDoer)
	credential := memberScopedDoer{}
	calls := 0
	var exchangedSource spacecredential.DelegationSource
	exchanger := memberCredentialExchanger(func(_ context.Context, source spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
		calls++
		exchangedSource = source
		return credential, nil
	})
	source, err := NewMemberSource(target, exchanger)
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithMemberSession(context.Background(), session)
	reader, err := source.AcquireReader(ctx, target)
	if err != nil || reader != credential || calls != 1 || exchangedSource != session {
		t.Fatal("member source did not exchange the held OAuth session for repository reads")
	}
	reader.Close()
	writer, err := source.AcquireWriter(ctx, target)
	if err != nil || writer == nil || calls != 1 {
		t.Fatal("proposal writes should use the held member OAuth lease directly")
	}
	writer.Close()
	foreign := target
	foreign.RepoDID = "did:plc:cccccccccccccccccccccccc"
	if _, err := source.AcquireReader(ctx, foreign); err == nil || calls != 1 {
		t.Fatal("member source admitted a foreign repository")
	}
	if _, err := source.AcquireWriter(context.Background(), target); err == nil || calls != 1 {
		t.Fatal("member source admitted a request without a live OAuth lease")
	}
}

type expiringMemberReader struct {
	memberScopedDoer
	expires time.Time
}

func (r expiringMemberReader) ExpiresAt() time.Time { return r.expires }

func TestSharedCalendarHourlyExchangeCounts(t *testing.T) {
	const member = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	const owner = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	const origin = "http://127.0.0.1:49999"
	target := officialspaces.Target{Origin: origin, RepoDID: member, SpaceURI: "at://" + owner + "/space/email.atmos.calendarPrototype/shared", Epoch: officialspaces.CalendarPinnedEpoch}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := authvault.Create(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	scopes, err := oauthclient.CalendarScopes(owner, "shared", false)
	if err != nil {
		t.Fatal(err)
	}
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	data := oauth.ClientSessionData{AccountDID: syntax.DID(member), SessionID: "member-grant", HostURL: origin, Scopes: scopes, AccessToken: "synthetic-access", DPoPPrivateKeyMultibase: key.Multibase()}
	if err := store.SaveSession(t.Context(), data); err != nil {
		t.Fatal(err)
	}
	manager, err := oauthclient.NewCalendar(oauthclient.CalendarConfig{Config: oauthclient.Config{DID: member, Origin: origin, SpaceKey: "shared", CallbackURL: "http://127.0.0.1:49153/oauth/callback", AllowHTTP: true}, AuthorityDID: owner}, store)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	calls := 0
	source, err := NewMemberSource(target, func(context.Context, spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
		calls++
		return expiringMemberReader{expires: now.Add(10 * time.Minute)}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	source.cache.Now = func() time.Time { return now }
	for range 60 {
		session, err := manager.AcquireDoer(t.Context(), data.SessionID)
		if err != nil {
			t.Fatal(err)
		}
		for range 3 {
			reader, err := source.AcquireReader(WithMemberSession(t.Context(), session), target)
			if err != nil {
				t.Fatal(err)
			}
			reader.Close()
		}
		session.Close()
		now = now.Add(time.Minute)
	}
	t.Logf("getDelegationToken=%d authorizeSpaceSync=%d per hour", calls, calls)
	if calls != 6 {
		t.Fatalf("exchanges/hour=%d; want 6", calls)
	}
	if _, err := source.AcquireReader(t.Context(), target); err == nil {
		t.Fatal("cached credential bypassed current member authorization")
	}
}
