package calendaroauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
)

type protectedConsent struct {
	consentStub
	states map[string]bool
}

func TestBrowserRecoveryBoundsRevocationAndRotatesAcrossProfiles(t *testing.T) {
	vault := testVault(t)
	owner := &managerStub{store: vault, did: testOwner}
	membership := &managerStub{store: vault, did: testOwner}
	member := &managerStub{store: vault, did: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"}
	browser, err := New(Config{
		BrokerOrigin: "https://spaces.example", ReturnURL: "https://comail.at/en/calendar", OwnerDID: testOwner, Store: vault,
		OwnerData:  Profile{ID: "owner-profile", DID: testOwner, Origin: "https://owner.example", Manager: owner},
		Membership: Profile{ID: "membership-profile", DID: testOwner, Origin: "https://owner.example", Manager: membership},
		Member:     Profile{ID: "member-profile", DID: member.did, Origin: "https://member.example", Manager: member}, Consent: consentStub{},
		InstallMember: func(context.Context, string) error { return nil }, ReauthorizeMember: func(context.Context, string, string) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	type grant struct{ did, state string }
	var grants []grant
	for n, name := range []string{"owner-data", "owner-membership", "member-calendar"} {
		profile, _ := browser.profile(name)
		for i := 0; i < 3; i++ {
			raw := make([]byte, 16)
			raw[0] = byte(n*3 + i + 1)
			state := base64.RawURLEncoding.EncodeToString(raw)
			flow := flowRecord{Version: 1, Profile: name, State: state, NonceHash: hash("synthetic-nonce"), Status: "started", Expires: time.Now().Add(-time.Minute)}
			if name == "member-calendar" {
				flow.InviteToken, flow.PolicyID, flow.MemberMode = strings.Repeat("A", 43), "policy-one", "reauthorize"
			}
			encoded, err := json.Marshal(flow)
			if err != nil {
				t.Fatal(err)
			}
			if err := vault.CreateRecord(t.Context(), "calendar-oauth-flow/"+hash(state), encoded, time.Time{}); err != nil {
				t.Fatal(err)
			}
			if err := vault.CreateRecord(t.Context(), cleanupPrefix(profile.Profile)+hash(state), []byte(state), time.Time{}); err != nil {
				t.Fatal(err)
			}
			if err := vault.SaveSession(t.Context(), oauth.ClientSessionData{AccountDID: syntax.DID(profile.DID), SessionID: state, HostURL: profile.Origin, AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh"}); err != nil {
				t.Fatal(err)
			}
			grants = append(grants, grant{did: profile.DID, state: state})
		}
	}
	for round := 1; round <= 2; round++ {
		if err := browser.RetireExpiredFlows(t.Context()); err != nil {
			t.Fatal(err)
		}
		if attempts := owner.retirements + membership.retirements + member.retirements; attempts != round*8 {
			t.Fatalf("unbounded or starved recovery: round=%d attempts=%d", round, attempts)
		}
	}
	for _, grant := range grants {
		if _, err := vault.GetSession(t.Context(), syntax.DID(grant.did), grant.state); !errors.Is(err, authvault.ErrNotFound) {
			t.Fatal("rotation left an expired grant unrecovered")
		}
	}
}

func (c protectedConsent) ProtectedSessionStates(context.Context) (map[string]bool, error) {
	return c.states, nil
}

func TestExpiredBrowserFlowCleanupSurvivesRestartAndProtectsActiveGrants(t *testing.T) {
	for _, name := range []string{"owner-data", "owner-membership", "member-calendar"} {
		for _, mode := range []string{"expired", "unexpired", "current", "retained", "fallback", "accepted", "foreign-client", "foreign-space", "foreign-profile", "foreign-origin", "foreign-did", "missing-index"} {
			if mode == "accepted" && name != "member-calendar" {
				continue
			}
			if mode == "fallback" && name == "member-calendar" {
				continue
			}
			t.Run(name+"/"+mode, func(t *testing.T) {
				dir := t.TempDir()
				if err := os.Chmod(dir, 0700); err != nil {
					t.Fatal(err)
				}
				vaultPath, keyPath := filepath.Join(dir, "oauth.enc"), filepath.Join(dir, "oauth.key")
				vault, err := authvault.Create(vaultPath, keyPath)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = vault.Close() })
				manager := &managerStub{store: vault, did: testOwner, origin: "https://owner.example"}
				if name == "member-calendar" {
					manager.did, manager.origin = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", "https://member.example"
				}
				protected := map[string]bool{}
				config := Config{
					BrokerOrigin: "https://spaces.example", ReturnURL: "https://comail.at/en/calendar", OwnerDID: testOwner, Store: vault, Secure: true,
					OwnerData:  Profile{ID: "owner-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager},
					Membership: Profile{ID: "membership-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager},
					Member:     Profile{ID: "member-profile", DID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", Origin: "https://member.example", Manager: manager},
					Consent:    protectedConsent{states: protected}, InstallMember: func(context.Context, string) error { return nil }, ReauthorizeMember: func(context.Context, string, string) error { return nil },
				}
				browser, err := New(config)
				if err != nil {
					t.Fatal(err)
				}
				now := time.Now().UTC()
				browser.now = func() time.Time { return now }
				invite, policy, memberMode := "", "", ""
				if name == "member-calendar" {
					invite, policy, memberMode = strings.Repeat("A", 43), "policy-one", "reauthorize"
				}
				ticket, err := browser.Issue(t.Context(), name, "request-cleanup-000001", invite, policy, memberMode)
				if err != nil {
					t.Fatal(err)
				}
				response := httptest.NewRecorder()
				browser.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/calendar/tickets/"+ticket, nil))
				if response.Code != http.StatusSeeOther {
					t.Fatalf("start=%d", response.Code)
				}
				profile, _ := browser.profile(name)
				state := manager.state
				if mode == "fallback" {
					path := filepath.Join(dir, "legacy-session")
					if err := os.WriteFile(path, []byte(state+"\n"), 0600); err != nil {
						t.Fatal(err)
					}
					if name == "owner-data" {
						config.OwnerData.FallbackSessionIDFile = path
					} else {
						config.Membership.FallbackSessionIDFile = path
					}
				}
				if err := vault.SaveSession(t.Context(), oauth.ClientSessionData{AccountDID: syntax.DID(manager.did), SessionID: state, HostURL: manager.origin, AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh"}); err != nil {
					t.Fatal(err)
				}
				if mode == "current" || mode == "retained" {
					if err := calendarprofile.Promote(t.Context(), vault, profile.ID, state); err != nil {
						t.Fatal(err)
					}
					if mode == "retained" {
						if err := calendarprofile.Promote(t.Context(), vault, profile.ID, strings.Repeat("B", 21)+"A"); err != nil {
							t.Fatal(err)
						}
					}
				}
				if mode == "accepted" {
					protected[state] = true
				}
				if mode == "missing-index" {
					if _, err := vault.ConsumeRecord(t.Context(), cleanupPrefix(profile.Profile)+hash(state)); err != nil {
						t.Fatal(err)
					}
				}
				if mode != "unexpired" {
					now = now.Add(callbackLifetime)
				}
				manager.metadata = manager.ClientMetadata()
				switch mode {
				case "foreign-client":
					manager.metadata.ClientID = "https://another.example/client.json"
				case "foreign-space":
					manager.metadata.Scope = "synthetic-different-calendar"
				case "foreign-profile":
					switch name {
					case "owner-data":
						config.OwnerData.ID = "other-owner"
					case "owner-membership":
						config.Membership.ID = "other-membership"
					case "member-calendar":
						config.Member.ID = "other-member"
					}
				case "foreign-origin":
					switch name {
					case "owner-data":
						config.OwnerData.Origin = "https://different.example"
					case "owner-membership":
						config.Membership.Origin = "https://different.example"
					case "member-calendar":
						config.Member.Origin = "https://different.example"
					}
				case "foreign-did":
					other := "did:plc:cccccccccccccccccccccccc"
					if name == "member-calendar" {
						config.Member.DID = other
					} else {
						config.OwnerDID, config.OwnerData.DID, config.Membership.DID = other, other, other
					}
				}
				browser.config = config
				cleanup, ok := any(browser).(interface{ RetireExpiredFlows(context.Context) error })
				if !ok {
					t.Fatal("expired browser authorization has no recovery path")
				}
				manager.retirementErr = errors.New("synthetic unconfirmed revocation")
				err = cleanup.RetireExpiredFlows(t.Context())
				if mode == "expired" {
					if err == nil || manager.retirements != 1 {
						t.Fatalf("expired grant not attempted: err=%v attempts=%d", err, manager.retirements)
					}
				} else if err != nil || manager.retirements != 0 {
					t.Fatalf("protected grant selected: err=%v attempts=%d", err, manager.retirements)
				}
				if _, err := vault.GetSession(t.Context(), syntax.DID(manager.did), state); err != nil {
					t.Fatal("unconfirmed or protected grant lost its handle")
				}
				if err := vault.Close(); err != nil {
					t.Fatal(err)
				}
				vault, err = authvault.Open(vaultPath, keyPath)
				if err != nil {
					t.Fatal(err)
				}
				config.Store, manager.store, manager.retirementErr = vault, vault, nil
				browser, err = New(config)
				if err != nil {
					t.Fatal(err)
				}
				browser.now = func() time.Time { return now }
				cleanup = any(browser).(interface{ RetireExpiredFlows(context.Context) error })
				if mode == "expired" {
					now = time.Now().UTC()
				}
				if err := cleanup.RetireExpiredFlows(t.Context()); err != nil {
					t.Fatal(err)
				}
				_, err = vault.GetSession(t.Context(), syntax.DID(manager.did), state)
				if mode == "expired" && !errors.Is(err, authvault.ErrNotFound) {
					t.Fatal("restart did not finish revocation")
				}
				if mode != "expired" && err != nil {
					t.Fatal("restart revoked a protected grant")
				}
				if mode == "expired" {
					// An exchange already in flight can persist after the first sweep.
					if err := vault.SaveSession(t.Context(), oauth.ClientSessionData{AccountDID: syntax.DID(manager.did), SessionID: state, HostURL: manager.origin, AccessToken: "synthetic-late-access", RefreshToken: "synthetic-late-refresh"}); err != nil {
						t.Fatal(err)
					}
					if err := cleanup.RetireExpiredFlows(t.Context()); err != nil {
						t.Fatal(err)
					}
					if _, err := vault.GetSession(t.Context(), syntax.DID(manager.did), state); !errors.Is(err, authvault.ErrNotFound) {
						t.Fatal("late exchange resurrected a retired grant")
					}
				}
			})
		}
	}
}
