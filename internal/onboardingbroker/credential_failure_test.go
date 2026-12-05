package onboardingbroker

import (
	"errors"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/spacecredential"
)

func TestReaderSourcePreservesFailedAcquisitionStep(t *testing.T) {
	private := errors.New("private-session-and-credential")
	for _, test := range []struct {
		name, stage, reason string
		ready               bool
		resume, issue       error
		status              int
	}{
		{name: "ready record", stage: "credential_ready", reason: "ready_record"},
		{name: "resume", ready: true, resume: private, stage: "credential_session", reason: "resume_session"},
		{name: "issuer", ready: true, issue: private, stage: "credential_issuer", reason: "issue_reader"},
		{name: "nested exchange", ready: true, issue: spacecredential.AcquisitionFailure("credential_exchange", "http_status", 503, private), stage: "credential_exchange", reason: "http_status", status: 503},
	} {
		t.Run(test.name, func(t *testing.T) {
			account := testOfficialAccount()
			store := newCredentialTestStore(t)
			if test.ready {
				putReadyRecord(t, store, account, "ready-session", nil)
			}
			source, err := newOfficialCredentialSource(account, store, &fakeReadySessionRuntime{member: &fakeMemberDoer{}, err: test.resume}, &fakeReaderIssuer{err: test.issue})
			if err != nil {
				t.Fatal(err)
			}
			_, err = source.AcquireReader(t.Context(), source.Target())
			var details *spacecredential.AcquisitionError
			if err == nil || !errors.As(err, &details) {
				t.Fatalf("missing acquisition step: %T", err)
			}
			if details.Stage() != test.stage || details.Reason() != test.reason || details.HTTPStatus() != test.status {
				t.Fatal("incorrect acquisition boundary")
			}
			if strings.Contains(err.Error(), private.Error()) {
				t.Fatal("private session context escaped")
			}
		})
	}
}
