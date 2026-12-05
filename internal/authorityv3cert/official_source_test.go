package authorityv3cert

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

func TestSessionCredentialSourcePinsTargetAndClearsSessionOnClose(t *testing.T) {
	target := officialspaces.Target{
		Origin: HostedAlphaOrigin, SpaceURI: "at://did:plc:test/space/email.atmos.mailbox/comail-cert-v3-test-run",
		RepoDID: "did:plc:test", Epoch: officialspaces.PinnedEpoch,
	}
	member := &fakeMemberDoer{}
	reader := &fakeScopedDoer{}
	source := &sessionCredentialSource{
		target: target, manager: &fakeMemberRuntime{member: member},
		exchanger: &fakeReaderRuntime{reader: reader}, sessionID: "opaque-session",
		lease: make(chan struct{}, 1),
	}
	source.lease <- struct{}{}

	wrong := target
	wrong.RepoDID = "did:plc:wrong"
	if _, err := source.AcquireWriter(t.Context(), wrong); !errors.Is(err, repository.ErrTarget) {
		t.Fatalf("wrong target error=%v", err)
	}
	writer, err := source.AcquireWriter(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	writer.Close()
	gotReader, err := source.AcquireReader(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	gotReader.Close()
	if member.closes != 2 || reader.closes != 1 {
		t.Fatalf("member closes=%d reader closes=%d", member.closes, reader.closes)
	}
	source.Close()
	source.Close()
	if source.sessionID != "" || source.manager != nil || source.exchanger != nil {
		t.Fatalf("source retained runtime: %+v", source)
	}
	if _, err := source.AcquireWriter(t.Context(), target); !errors.Is(err, repository.ErrUnauthorized) {
		t.Fatalf("closed source error=%v", err)
	}
}

func TestValidOpaqueSessionID(t *testing.T) {
	for _, value := range []string{"", "has space", "has\nnewline", string(make([]byte, 1025))} {
		if validOpaqueSessionID(value) {
			t.Fatalf("accepted %q", value)
		}
	}
	if !validOpaqueSessionID("opaque-session_123") {
		t.Fatal("rejected bounded opaque session")
	}
}

type fakeMemberRuntime struct{ member memberDoer }

func (runtime *fakeMemberRuntime) AcquireDoer(context.Context, string) (memberDoer, error) {
	return runtime.member, nil
}

type fakeReaderRuntime struct{ reader officialspaces.ScopedDoer }

func (runtime *fakeReaderRuntime) Acquire(context.Context, spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
	return runtime.reader, nil
}

type fakeScopedDoer struct{ closes int }

func (*fakeScopedDoer) Do(context.Context, *http.Request, string) (*http.Response, error) {
	return nil, errors.New("unused")
}
func (doer *fakeScopedDoer) Close() { doer.closes++ }

type fakeMemberDoer struct{ fakeScopedDoer }

func (*fakeMemberDoer) WithDelegation(context.Context, func(string) error) error {
	return oauthclient.ErrDelegationConsumed
}
