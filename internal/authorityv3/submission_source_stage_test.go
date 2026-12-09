package authorityv3

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

type integrityFailingSource struct{ officialWriter }

func (integrityFailingSource) ReadSourceAuthenticatedRepository(context.Context) (*officialspaces.SourceAuthenticatedRepository, error) {
	return nil, fmt.Errorf("%w: record inventory content mismatch", mailbox.ErrIntegrity)
}

// The outgoing-queue read names its failed step, so the log can say where a
// mailbox's integrity check fails without logging its records.
func TestSubmissionSourceFailureNamesTheStep(t *testing.T) {
	engine := &OfficialEngine{client: integrityFailingSource{}}
	_, err := engine.readSubmissionSource(t.Context())
	var failure *inventoryReadError
	if !errors.Is(err, mailbox.ErrIntegrity) || !errors.As(err, &failure) || failure.stage != "submission_source" {
		t.Fatalf("error=%v", err)
	}
}
