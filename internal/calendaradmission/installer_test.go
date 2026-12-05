package calendaradmission

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendarinvite"
	"github.com/comail-atproto/space-host/internal/calendarmembership"
	"github.com/comail-atproto/space-host/internal/calendarstate"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

const ownerDID = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
const memberDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
const calendarSpace = "at://" + ownerDID + "/space/email.atmos.calendarPrototype/shared"

var ownerTarget = officialspaces.Target{Origin: "https://owner.example", SpaceURI: calendarSpace, RepoDID: ownerDID, Epoch: officialspaces.CalendarPinnedEpoch}

type consentFake struct {
	denied bool
	calls  int
}

func (c *consentFake) SpaceURI() string { return calendarSpace }
func (c *consentFake) WithAcceptedAuthorization(_ context.Context, token string, action func(calendarinvite.Acceptance) error) error {
	c.calls++
	if c.denied || token != "private-token" {
		return calendarinvite.ErrAuthentication
	}
	return action(calendarinvite.Acceptance{SpaceURI: calendarSpace, MemberDID: memberDID, Role: "viewer", PolicyID: "policy-one", AcceptedAt: time.Now()})
}

type ownerFake struct {
	committed                            bool
	prepares, commits                    int
	failPrepareAt                        int
	failCommit, loseResponse, unobserved bool
	changePlanAt                         int
}

func (o *ownerFake) prepare(_ context.Context, a calendarinvite.Acceptance) (membershipPlan, error) {
	o.prepares++
	if o.prepares == o.failPrepareAt {
		return membershipPlan{}, errors.New("synthetic-private-policy-error")
	}
	create := officialspaces.Create{Collection: "email.atmos.calendarPrototype.policy", RKey: "policy-two", Value: []byte(`{"synthetic":"policy-two"}`)}
	if o.prepares == o.changePlanAt {
		create.Value = []byte(`{"synthetic":"changed-policy"}`)
	}
	return membershipPlan{create: create, committed: o.committed}, nil
}
func (o *ownerFake) commit(_ context.Context, _ officialspaces.Create) error {
	o.commits++
	if o.failCommit {
		return errors.New("synthetic-private-write-error")
	}
	if !o.unobserved {
		o.committed = true
	}
	if o.loseResponse {
		return errors.New("synthetic-private-response-error")
	}
	return nil
}

type providerFake struct {
	present, deny, unobserved bool
	grants, inspects          int
}

func (p *providerFake) Grant(_ context.Context, did string) error {
	p.grants++
	if did != memberDID || p.deny {
		return errors.New("synthetic-private-grant-error")
	}
	p.present = true
	return nil
}
func (p *providerFake) Inspect(context.Context) ([]calendarmembership.Member, error) {
	p.inspects++
	if p.unobserved {
		return nil, nil
	}
	if p.present {
		return []calendarmembership.Member{{DID: memberDID, Read: true, Write: true}}, nil
	}
	return []calendarmembership.Member{}, nil
}
func fixture(t *testing.T) (*Installer, *consentFake, *ownerFake, *providerFake) {
	t.Helper()
	c, o, p := &consentFake{}, &ownerFake{}, &providerFake{}
	i, err := newInstaller(c, o, p, ownerTarget)
	if err != nil {
		t.Fatal(err)
	}
	return i, c, o, p
}
func TestInstallRequiresConsentAndReadBackAndRetries(t *testing.T) {
	i, c, o, p := fixture(t)
	result, err := i.Install(t.Context(), "private-token")
	if err != nil || result.PolicyID != "policy-two" || o.commits != 1 || p.grants != 1 || p.inspects != 1 {
		t.Fatal("admission not confirmed")
	}
	if _, err := i.Install(t.Context(), "private-token"); err != nil || c.calls != 2 || o.commits != 1 || p.grants != 1 {
		t.Fatal("retry changed membership or skipped live consent")
	}
	p.present = false
	if _, err := i.Install(t.Context(), "private-token"); err == nil || p.grants != 1 {
		t.Fatal("retry regranted removed provider membership")
	}
}
func TestInstallRejectsFailuresWithoutAcknowledging(t *testing.T) {
	for _, mode := range []string{"consent", "policy before grant", "policy after grant", "grant", "commit", "canonical read-back", "provider read-back", "changed prepared bytes"} {
		t.Run(mode, func(t *testing.T) {
			i, c, o, p := fixture(t)
			switch mode {
			case "consent":
				c.denied = true
			case "policy before grant":
				o.failPrepareAt = 1
			case "policy after grant":
				o.failPrepareAt = 2
			case "grant":
				p.deny = true
			case "commit":
				o.failCommit = true
			case "canonical read-back":
				o.unobserved = true
			case "provider read-back":
				p.unobserved = true
			case "changed prepared bytes":
				o.changePlanAt = 2
			}
			if result, err := i.Install(t.Context(), "private-token"); err == nil || result.PolicyID != "" {
				t.Fatal("failed admission acknowledged")
			}
			if (mode == "consent" || mode == "policy before grant") && (p.grants != 0 || o.commits != 0) {
				t.Fatal("mutated before consent/current policy")
			}
			if (mode == "policy after grant" || mode == "grant" || mode == "changed prepared bytes") && o.commits != 0 {
				t.Fatal("published unapproved policy")
			}
		})
	}
}
func TestInstallRecoversLostCanonicalResponse(t *testing.T) {
	i, _, o, p := fixture(t)
	o.loseResponse = true
	if _, err := i.Install(t.Context(), "private-token"); err == nil || !o.committed {
		t.Fatal("lost response acknowledged")
	}
	restored, err := newInstaller(i.consent, o, p, ownerTarget)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Install(t.Context(), "private-token"); err != nil || o.commits != 1 || p.grants != 1 {
		t.Fatal("restart retry did not use canonical checkpoint")
	}
}
func TestInstallRejectsInvalidTarget(t *testing.T) {
	c, o, p := &consentFake{}, &ownerFake{}, &providerFake{}
	for _, target := range []officialspaces.Target{{Origin: ownerTarget.Origin, SpaceURI: calendarSpace, RepoDID: memberDID, Epoch: officialspaces.CalendarPinnedEpoch}, {Origin: ownerTarget.Origin, SpaceURI: calendarSpace, RepoDID: ownerDID, Epoch: officialspaces.PinnedEpoch}} {
		if _, err := newInstaller(c, o, p, target); err == nil {
			t.Fatal("foreign target admitted")
		}
	}
	if _, err := New(nil, nil, nil); err == nil {
		t.Fatal("missing runtime admitted")
	}
}

func TestNewBindsConsentOwnerAndProviderTargets(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("constructor made HTTP request") }))
	defer server.Close()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(directory, "oauth.enc"), filepath.Join(directory, "oauth.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	manager, err := oauthclient.NewCalendar(oauthclient.CalendarConfig{Config: oauthclient.Config{DID: memberDID, Origin: server.URL, SpaceKey: "shared", ClientID: handlerOrigin + "/oauth/calendar/client/" + issuedToken + "/metadata.json", CallbackURL: handlerOrigin + "/oauth/calendar/callback/" + issuedToken, AllowHTTP: true}, AuthorityDID: ownerDID}, vault)
	if err != nil {
		t.Fatal(err)
	}
	consent, err := calendarinvite.New(calendarinvite.Config{SpaceURI: calendarSpace, MemberDID: memberDID, MemberOrigin: server.URL, Role: "viewer", PolicyID: "policy-one", ExpiresAt: time.Now().Add(time.Hour), AllowHTTP: true}, vault, manager)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := officialspaces.NewCalendar(officialspaces.Config{Origin: ownerTarget.Origin, SpaceAuthorityDID: ownerDID, RepoDID: ownerDID, SpaceKey: "shared", Epoch: officialspaces.CalendarPinnedEpoch, ApplicationRecordValidator: calendarstate.ValidateCreate}, unusedSource{}, unusedSource{})
	if err != nil {
		t.Fatal(err)
	}
	for _, origin := range []string{ownerTarget.Origin, "https://foreign.example"} {
		provider, err := calendarmembership.New(calendarmembership.Config{Origin: origin, SpaceURI: calendarSpace, Epoch: officialspaces.CalendarPinnedEpoch}, unusedSource{})
		if err != nil {
			t.Fatal(err)
		}
		installer, err := New(consent, owner, provider)
		if origin == ownerTarget.Origin {
			if err != nil || installer == nil {
				t.Fatal("exact constructor failed")
			}
		} else if err == nil {
			t.Fatal("foreign authority PDS accepted")
		}
		handler, err := NewHandler(HandlerConfig{Browser: calendarinvite.BrowserConfig{BrokerOrigin: handlerOrigin}, OwnerToken: ownerBearer}, consent, owner, provider)
		if origin == ownerTarget.Origin {
			if err != nil || handler == nil {
				t.Fatal("exact handler constructor failed")
			}
			if _, err := consent.ExistingInvitation(t.Context()); !errors.Is(err, calendarinvite.ErrNotIssued) {
				t.Fatal("constructor issued an invitation")
			}
		} else if err == nil {
			t.Fatal("handler accepted a foreign provider")
		}
	}
}

type unusedSource struct{}

func (unusedSource) AcquireWriter(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error) {
	return nil, errors.New("unused")
}
func (unusedSource) AcquireReader(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error) {
	return nil, errors.New("unused")
}
func (unusedSource) Do(context.Context, *http.Request, string) (*http.Response, error) {
	return nil, errors.New("unused")
}
