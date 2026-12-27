package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendaroauth"
	"github.com/comail-atproto/space-host/internal/contactapi"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/golang-jwt/jwt/v5"
)

func groupwareAccountProfile(kind, space string) string {
	digest := sha256.Sum256([]byte(kind + "-account-v1\x00" + space + "\x00owner-data"))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func contactsAccountConfig(c contactsConfig, account onboardingbroker.Account) contactsConfig {
	c.PerAccount = false
	c.ActorDID, c.PDSOrigin, c.SpaceKey, c.AddressBookID = account.DID, account.PDSOrigin, "personal", "personal"
	c.ProfileID = groupwareAccountProfile("contacts", "at://"+account.DID+"/space/"+contacts.SpaceType+"/personal")
	if account.ReplaceContacts {
		c.replacementID = account.MailboxReplacementID
	}
	return c
}

func filesAccountConfig(c filesConfig, account onboardingbroker.Account) filesConfig {
	c.PerAccount = false
	provider := slices.IndexFunc(c.PrivateByteQualifications, func(qualification filesProviderQualification) bool {
		return qualification.Origin == account.PDSOrigin && qualification.Epoch == c.Epoch
	})
	c.PrivateByteTransportQualified = c.PrivateByteTransportQualified && provider >= 0
	c.blobWrites = c.PrivateByteTransportQualified && c.PrivateByteQualifications[provider].BlobWrites
	c.PrivateByteQualifications = nil
	c.ActorDID, c.PDSOrigin, c.SpaceKey = account.DID, account.PDSOrigin, "private"
	c.ProfileID = groupwareAccountProfile("files", "at://"+account.DID+"/space/"+fileauthority.PersonalSpaceType+"/private")
	return c
}

type groupwareRuntime interface {
	http.Handler
	Close()
}

// Account selection uses only the admitted directory. Each resource handler
// verifies its exact signed request before opening a vault or using the PDS.
type groupwareAccountsRuntime struct {
	inboxLogin bool
	// apiPrefix is set only when the API is not at /<kind>/api/v1/.
	apiPrefix                         string
	origin, kind, vaultFile, vaultKey string
	directory                         *onboardingbroker.AccountDirectory
	profile                           func(onboardingbroker.Account) string
	build                             func(onboardingbroker.Account) groupwareRuntime
	mu                                sync.Mutex
	handlers                          map[string]groupwareRuntime
	closed                            bool
}

func newContactsAccountsRuntime(origin string, c contactsConfig, directory *onboardingbroker.AccountDirectory, options contactBuildOptions) *groupwareAccountsRuntime {
	return &groupwareAccountsRuntime{origin: origin, kind: "contacts", inboxLogin: options.inbox != nil, vaultFile: c.VaultFile, vaultKey: c.VaultKeyFile, directory: directory,
		profile: func(account onboardingbroker.Account) string {
			return contactsOAuthProfile(contactsAccountConfig(c, account))
		},
		build: func(account onboardingbroker.Account) groupwareRuntime {
			selected := contactsAccountConfig(c, account)
			if options.inbox != nil && selected.replacementID == "" {
				runtime := newContactsRuntime(origin, &selected, func(ctx context.Context) (*contactapi.PersonalContacts, func(), error) {
					personal, err := newContactsAuthority(origin, selected, options, nil, nil)
					return personal, func() {}, err
				})
				runtime.metadata = nil
				return runtime
			}
			consentOptions := options
			consentOptions.inbox = nil
			return newContactsConsentRuntime(origin, &selected, consentOptions)
		}, handlers: map[string]groupwareRuntime{}}
}

func newFilesAccountsRuntime(origin string, c filesConfig, directory *onboardingbroker.AccountDirectory, options contactBuildOptions) *groupwareAccountsRuntime {
	return &groupwareAccountsRuntime{origin: origin, kind: "files", inboxLogin: options.inbox != nil, vaultFile: c.VaultFile, vaultKey: c.VaultKeyFile, directory: directory,
		profile: func(account onboardingbroker.Account) string { return filesAccountConfig(c, account).ProfileID },
		build: func(account onboardingbroker.Account) groupwareRuntime {
			selected := filesAccountConfig(c, account)
			return newFilesRuntime(origin, &selected, options)
		}, handlers: map[string]groupwareRuntime{}}
}

func (g *groupwareAccountsRuntime) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	for _, handler := range g.handlers {
		handler.Close()
	}
	g.handlers = nil
}

func (g *groupwareAccountsRuntime) isContactsReplacement(account onboardingbroker.Account) bool {
	return g.kind == "contacts" && account.ReplaceContacts && account.MailboxReplacementID != ""
}

func (g *groupwareAccountsRuntime) accountForResource(account onboardingbroker.Account) onboardingbroker.Account {
	// dropb.at keeps its files on the member's own PDS, wherever mail is.
	if g.isContactsReplacement(account) || g.kind == calendaroauth.KindDropbat {
		return account
	}
	return account.GroupwareAccount()
}

func (g *groupwareAccountsRuntime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	contactRuntimeHeaders(w)
	origin, _ := url.Parse(g.origin)
	if r.Host != origin.Host || r.URL.RawPath != "" || r.URL.Fragment != "" || len(r.URL.RawQuery) > 8192 {
		contactRuntimeProblem(w, http.StatusBadRequest)
		return
	}
	var account onboardingbroker.Account
	var found bool
	api := cmp.Or(g.apiPrefix, "/"+g.kind+"/api/v1/")
	tickets := "/oauth/" + g.kind + "/tickets/"
	if strings.HasPrefix(r.URL.Path, api) {
		raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if len(r.Header.Values("Authorization")) != 1 || raw == r.Header.Get("Authorization") || len(raw) > 8192 || len(r.Header.Values("Origin")) != 0 || hasCalendarSecFetchHeader(r.Header) {
			contactRuntimeProblem(w, http.StatusUnauthorized)
			return
		}
		claims := new(jwt.RegisteredClaims)
		if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
			contactRuntimeProblem(w, http.StatusUnauthorized)
			return
		}
		account, found = g.directory.Resolve(claims.Subject, "")
		account = g.accountForResource(account)
	} else if ticket, ok := strings.CutPrefix(r.URL.Path, tickets); ok && r.Method == http.MethodGet && calendaroauth.ValidTicket(ticket) {
		if g.inboxLogin && (g.kind != "contacts" || !slices.ContainsFunc(g.directory.Snapshot(), g.isContactsReplacement)) {
			contactRuntimeProblem(w, http.StatusNotFound)
			return
		}
		vault, err := authvault.Open(g.vaultFile, g.vaultKey)
		if err != nil {
			contactRuntimeProblem(w, http.StatusNotFound)
			return
		}
		actor, err := calendaroauth.TicketOwner(r.Context(), vault, g.kind, ticket, time.Now().UTC())
		_ = vault.Close()
		if err == nil {
			account, found = g.directory.Resolve(actor, "")
			found = found && (!g.inboxLogin || g.isContactsReplacement(account))
			account = g.accountForResource(account)
		}
	} else if r.Method == http.MethodGet {
		for _, candidate := range g.directory.Snapshot() {
			if g.inboxLogin && !g.isContactsReplacement(candidate) {
				continue
			}
			candidate = g.accountForResource(candidate)
			profile := g.profile(candidate)
			if r.URL.Path == "/oauth/"+g.kind+"/client/"+profile+"/metadata.json" || r.URL.Path == "/oauth/"+g.kind+"/callback/"+profile {
				account, found = candidate, true
				break
			}
		}
	}
	if !found {
		contactRuntimeProblem(w, http.StatusNotFound)
		return
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		contactRuntimeProblem(w, http.StatusServiceUnavailable)
		return
	}
	key := account.DID + "\x00" + account.PDSOrigin
	handler := g.handlers[key]
	if handler == nil {
		handler = g.build(account)
		g.handlers[key] = handler
	}
	g.mu.Unlock()
	handler.ServeHTTP(w, r)
}
