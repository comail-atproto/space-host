package onboardingbroker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

func TestCredentialTargetComparison(t *testing.T) {
	source, err := newOfficialCredentialSource(testOfficialAccount(), newCredentialTestStore(t), &fakeReadySessionRuntime{}, &fakeReaderIssuer{})
	if err != nil {
		t.Fatal(err)
	}
	for _, missing := range []bool{false, true} {
		current := source
		if missing {
			current = nil
		}
		wrong := source.Target()
		wrong.SpaceURI += "-other"
		for name, check := range map[string]func() error{
			"reader":             func() error { _, err := current.AcquireReader(t.Context(), wrong); return err },
			"writer":             func() error { _, err := current.AcquireWriter(t.Context(), wrong); return err },
			"submission grant":   func() error { _, err := current.SubmissionCollectionsGranted(t.Context(), wrong); return err },
			"IMAP grant":         func() error { _, err := current.IMAPCollectionsGranted(t.Context(), wrong); return err },
			"submission consent": func() error { _, err := current.SubmissionReauthorizationRequired(t.Context(), wrong); return err },
		} {
			if err := check(); !errors.Is(err, repository.ErrTarget) || errors.Is(err, repository.ErrConfirmedTargetMismatch) == missing {
				t.Errorf("%s missing=%t: error=%v; want confirmed=%t", name, missing, err, !missing)
			}
		}
	}
}

func TestStoreHandlerCredentialTargetMismatch(t *testing.T) {
	account := Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Handle: "alice.example.test", PDSOrigin: "https://pds.example.test", SpaceKey: "primary"}
	for _, field := range []string{"origin", "space", "repository", "epoch", "missing source", "HTTP target"} {
		t.Run(field, func(t *testing.T) {
			runtime := &fakeReadySessionRuntime{}
			source, err := newOfficialCredentialSource(account, newCredentialTestStore(t), runtime, &fakeReaderIssuer{})
			if err != nil {
				t.Fatal(err)
			}
			// The client and HTTP binding agree, but the source admitted another target.
			switch field {
			case "origin":
				source.target.Origin = "https://other.example.test"
			case "space":
				source.target.SpaceURI += "-other"
			case "repository":
				source.target.RepoDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
			case "epoch":
				source.target.Epoch = "other-epoch"
			case "missing source":
				source = nil
			}
			client, err := officialspaces.New(officialspaces.Config{
				Origin: account.PDSOrigin, SpaceAuthorityDID: account.DID, RepoDID: account.DID,
				SpaceKey: account.SpaceKey, Epoch: officialspaces.PinnedEpoch,
				RepoSigningKeys:            targetTestRepoResolver{account.PDSOrigin},
				ApplicationRecordValidator: mailboxstate.ValidateOfficialCreate,
			}, source, source)
			if err != nil {
				t.Fatal(err)
			}
			wire := client.Target()
			target := authorityv3.Target{ProviderID: client.TransportID(), Origin: wire.Origin, SpaceURI: wire.SpaceURI,
				RepoDID: wire.RepoDID, Epoch: wire.Epoch, AuthorityCertificateGeneration: authorityv3.AuthorityGeneration}
			engine, err := authorityv3.NewOfficialEngine(client, target)
			if err != nil {
				t.Fatal(err)
			}
			handler, err := authorityv3.NewHandler(authorityv3.Config{Token: "authority", Target: target, Engine: engine})
			if err != nil {
				t.Fatal(err)
			}
			if field == "HTTP target" {
				target.SpaceURI += "-other"
			}
			body, err := json.Marshal(map[string]any{
				"version": authorityv3.ProtocolVersion, "target": target, "recipientDid": account.DID,
				"placement": authorityv3.Placement{Folders: []authorityv3.FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}}},
				"message":   map[string]any{"raw": []byte("synthetic mail")},
			})
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, "/v3/messages/store", bytes.NewReader(body))
			request.Header.Set("Authorization", "Bearer authority")
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			status, want := http.StatusBadGateway, "{\"category\":\"target\",\"error\":\"StoreFailed\"}\n"
			if field == "missing source" {
				want = "{\"error\":\"StoreFailed\"}\n"
			} else if field == "HTTP target" {
				status, want = http.StatusBadRequest, "{\"error\":\"InvalidRequest\"}\n"
			}
			if response.Code != status || response.Body.String() != want {
				t.Fatalf("status=%d body=%s; want %d %s", response.Code, response.Body.String(), status, want)
			}
			if runtime.calls != 0 {
				t.Fatalf("target refusal resumed OAuth %d times", runtime.calls)
			}
		})
	}
}

// Origin validation uses local discovery; no network request precedes acquisition.
type targetTestRepoResolver struct{ origin string }

func (r targetTestRepoResolver) ResolveRepoSource(context.Context, syntax.DID, bool) (string, atcrypto.PublicKey, error) {
	return r.origin, nil, nil
}
