package officialspaces

import (
	"context"
	"strings"

	"github.com/comail-atproto/space-host/internal/fileauthority"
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
