package officialspaces

import (
	"context"
	"errors"
	"strings"

	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

// FilePersonalCredentialSource lends an exact file-profile OAuth writer and
// exchanges a fresh delegated reader for each authenticated source operation.
// It stores only an opaque encrypted-vault session identifier.
type FilePersonalCredentialSource struct {
	target    Target
	manager   fileMemberRuntime
	exchanger fileReaderRuntime
	sessionID string
}

type fileMemberDoer interface {
	ScopedDoer
	spacecredential.DelegationSource
}

type fileMemberRuntime interface {
	AcquireDoer(context.Context, string) (fileMemberDoer, error)
}

type fileReaderRuntime interface {
	Acquire(context.Context, spacecredential.DelegationSource) (ScopedDoer, error)
}

type fileOAuthManager struct{ manager *oauthclient.Manager }

func (manager fileOAuthManager) AcquireDoer(ctx context.Context, sessionID string) (fileMemberDoer, error) {
	return manager.manager.AcquireDoer(ctx, sessionID)
}

type fileCredentialExchanger struct{ exchanger *spacecredential.Exchanger }

func (exchanger fileCredentialExchanger) Acquire(ctx context.Context, source spacecredential.DelegationSource) (ScopedDoer, error) {
	return exchanger.exchanger.Acquire(ctx, source)
}

// NewFilePersonalCredentialSource connects a real file OAuth session to its
// separate Space credential exchanger. Runtime activation remains the caller's
// responsibility; this constructor does not mint consent or configure a host.
func NewFilePersonalCredentialSource(target Target, manager *oauthclient.Manager, exchanger *spacecredential.Exchanger, sessionID string) (*FilePersonalCredentialSource, error) {
	if !validFileCredentialTarget(target) || manager == nil || exchanger == nil {
		return nil, errors.New("officialspaces: file OAuth manager and credential exchanger are required")
	}
	key, _ := parseFilePersonalTarget(target)
	if !manager.MatchesFilePersonalTarget(target.Origin, target.RepoDID, key) || !exchanger.MatchesFilePersonalTarget(target.Origin, target.RepoDID, key) {
		return nil, repository.ErrTarget
	}
	return newFilePersonalCredentialSource(target, fileOAuthManager{manager: manager}, fileCredentialExchanger{exchanger: exchanger}, sessionID)
}

func newFilePersonalCredentialSource(target Target, manager fileMemberRuntime, exchanger fileReaderRuntime, sessionID string) (*FilePersonalCredentialSource, error) {
	if !validFileCredentialTarget(target) || manager == nil || exchanger == nil || !validFileSessionID(sessionID) {
		return nil, repository.ErrTarget
	}
	return &FilePersonalCredentialSource{target: target, manager: manager, exchanger: exchanger, sessionID: sessionID}, nil
}

func validFileCredentialTarget(target Target) bool {
	if !ValidFilePersonalTarget(target.SpaceURI, target.Epoch) {
		return false
	}
	key, ok := parseFilePersonalTarget(target)
	if !ok {
		return false
	}
	expected, err := fileauthority.NewTarget(target.Origin, target.RepoDID, key)
	return err == nil && expected.SpaceURI == target.SpaceURI
}

func validFileSessionID(value string) bool {
	if value == "" || len(value) > 1024 {
		return false
	}
	return !strings.ContainsAny(value, " \t\r\n\x7f")
}

func (source *FilePersonalCredentialSource) AcquireWriter(ctx context.Context, target Target) (ScopedDoer, error) {
	if source == nil || ctx == nil || target != source.target || source.manager == nil || source.sessionID == "" {
		return nil, repository.ErrTarget
	}
	return source.manager.AcquireDoer(ctx, source.sessionID)
}

func (source *FilePersonalCredentialSource) AcquireReader(ctx context.Context, target Target) (ScopedDoer, error) {
	if source == nil || ctx == nil || target != source.target || source.manager == nil || source.exchanger == nil || source.sessionID == "" {
		return nil, repository.ErrTarget
	}
	member, err := source.manager.AcquireDoer(ctx, source.sessionID)
	if err != nil {
		return nil, err
	}
	defer member.Close()
	reader, err := source.exchanger.Acquire(ctx, member)
	if err != nil {
		if reader != nil {
			reader.Close()
		}
		return nil, err
	}
	if reader == nil {
		return nil, repository.ErrUnauthorized
	}
	return reader, nil
}

var _ WriterSource = (*FilePersonalCredentialSource)(nil)
var _ CredentialSource = (*FilePersonalCredentialSource)(nil)
