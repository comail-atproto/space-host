package authorityv3

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

type unusedHabitatCredentials struct{}

func (unusedHabitatCredentials) AcquireWriter(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error) {
	return nil, errors.New("unused synthetic writer")
}
func (unusedHabitatCredentials) AcquireReader(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error) {
	return nil, errors.New("unused synthetic reader")
}

func TestHabitatEngineRequiresSeparateExactProfileAndCertificate(t *testing.T) {
	credentials := unusedHabitatCredentials{}
	target := testOfficialEngineTarget()
	target.Epoch = officialspaces.HabitatPinnedEpoch
	target.ProviderID = "habitat-spaces-transport@" + target.Epoch
	config := officialspaces.Config{Origin: target.Origin, SpaceAuthorityDID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", RepoDID: target.RepoDID, SpaceKey: "primary", Epoch: target.Epoch, ApplicationRecordValidator: mailboxstate.ValidateOfficialCreate}
	client, err := officialspaces.NewHabitat(config, credentials, credentials)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewOfficialEngine(client, target); !errors.Is(err, repository.ErrTarget) {
		t.Fatalf("official constructor accepted Habitat: %v", err)
	}
	engine, err := NewHabitatEngine(client, target)
	if err != nil {
		t.Fatal(err)
	}
	caps, err := engine.Capabilities(context.Background())
	if err != nil || caps.AuthorityCertificateSHA256 != target.AuthorityCertificateSHA256 {
		t.Fatalf("unbound capabilities: %v", err)
	}
	for _, field := range []string{"certificate", "epoch", "origin", "repo", "space", "provider"} {
		wrong := target
		switch field {
		case "certificate":
			wrong.AuthorityCertificateSHA256 = ""
		case "epoch":
			wrong.Epoch = officialspaces.PinnedEpoch
		case "origin":
			wrong.Origin = "https://other.example"
		case "repo":
			wrong.RepoDID = "did:plc:" + strings.Repeat("c", 24)
		case "space":
			wrong.SpaceURI += "-other"
		case "provider":
			wrong.ProviderID = "official-spaces-transport@" + officialspaces.PinnedEpoch
		}
		if _, err := NewHabitatEngine(client, wrong); err == nil {
			t.Fatalf("accepted wrong %s", field)
		}
	}
	config.Epoch = officialspaces.PinnedEpoch
	official, err := officialspaces.New(config, credentials, credentials)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewHabitatEngine(official, testOfficialEngineTarget()); !errors.Is(err, repository.ErrTarget) {
		t.Fatalf("Habitat constructor accepted official: %v", err)
	}
}
