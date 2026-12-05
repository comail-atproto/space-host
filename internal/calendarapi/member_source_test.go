package calendarapi

import (
	"context"
	"net/http"
	"testing"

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
