package officialspaces

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

func TestFilePersonalCredentialSourcePinsTargetAndUsesSeparateReader(t *testing.T) {
	target := Target{Origin: "https://spaces.example", SpaceURI: "at://" + testDID + "/space/email.atmos.filePersonal/private", RepoDID: testDID, Epoch: FilePersonalPinnedEpoch}
	member := &fileCredentialMember{}
	reader := &fileCredentialDoer{}
	source, err := newFilePersonalCredentialSource(target, &fileCredentialManager{member: member}, &fileTestCredentialExchanger{reader: reader}, "opaque-session")
	if err != nil {
		t.Fatal(err)
	}
	foreign := target
	foreign.SpaceURI = "at://" + testDID + "/space/email.atmos.filePersonal/other"
	if _, err := source.AcquireWriter(t.Context(), foreign); !errors.Is(err, repository.ErrTarget) {
		t.Fatal("file source accepted foreign Space", err)
	}
	writer, err := source.AcquireWriter(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	writer.Close()
	acquired, err := source.AcquireReader(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	acquired.Close()
	if member.closes != 2 || reader.closes != 1 {
		t.Fatalf("member closes=%d reader closes=%d", member.closes, reader.closes)
	}
}

type fileCredentialManager struct{ member fileMemberDoer }

func (manager *fileCredentialManager) AcquireDoer(context.Context, string) (fileMemberDoer, error) {
	return manager.member, nil
}

type fileTestCredentialExchanger struct{ reader ScopedDoer }

func (exchanger *fileTestCredentialExchanger) Acquire(context.Context, spacecredential.DelegationSource) (ScopedDoer, error) {
	return exchanger.reader, nil
}

type fileCredentialDoer struct{ closes int }

func (*fileCredentialDoer) Do(context.Context, *http.Request, string) (*http.Response, error) {
	return nil, errors.New("unused")
}
func (doer *fileCredentialDoer) Close() { doer.closes++ }

type fileCredentialMember struct{ fileCredentialDoer }

func (*fileCredentialMember) WithDelegation(context.Context, func(string) error) error {
	return oauthclient.ErrDelegationConsumed
}
