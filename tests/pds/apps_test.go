//go:build pdslab

// Package pds signs in to Comail's apps with a real PDS. run.sh starts
// the PDS. See docs/pds-tests.md.
package pds

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/settings"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

const (
	pdsOrigin   = "https://pds.lab.comail.at"
	inboxOrigin = "https://inbox.comail.at"
	password    = "lab-pass-1"
)

var (
	clients  = http.NewServeMux()
	inboxKey atcrypto.PrivateKey
)

type member struct{ did, handle string }

// TestMain serves Comail's client documents, as inbox.comail.at does, and waits
// for the PDS.
func TestMain(m *testing.M) {
	go func() { panic(http.ListenAndServe(":8080", clients)) }()
	var err error
	if inboxKey, err = atcrypto.GeneratePrivateKeyP256(); err != nil {
		panic(err)
	}
	metadata, err := oauthclient.SharedInboxMetadata(inboxOrigin, inboxKey, true)
	if err != nil {
		panic(err)
	}
	publish(metadata)
	clients.Handle("/", browserFront())
	for until := time.Now().Add(90 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		response, err := http.Get(pdsOrigin + "/xrpc/com.atproto.server.describeServer")
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
			err = errors.New(response.Status)
		}
		if time.Now().After(until) {
			fmt.Fprintln(os.Stderr, "the PDS did not start:", err)
			os.Exit(1)
		}
	}
	fmt.Println("PDS version:", version())
	os.Exit(m.Run())
}

func version() string {
	response, err := http.Get(pdsOrigin + "/xrpc/_health")
	if err != nil {
		return "unknown"
	}
	defer response.Body.Close()
	var health struct{ Version string }
	if json.NewDecoder(response.Body).Decode(&health) != nil || health.Version == "" {
		return "unknown"
	}
	return health.Version
}

func publish(metadata oauth.ClientMetadata) {
	data, err := json.Marshal(metadata)
	if err != nil {
		panic(err)
	}
	target, err := url.Parse(metadata.ClientID)
	if err != nil {
		panic(err)
	}
	clients.HandleFunc("GET "+target.Path, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	})
}

func newMember(t *testing.T, name string) member {
	t.Helper()
	if os.Getenv("MEMBERS") != "" {
		return olderMember(t)
	}
	handle := fmt.Sprintf("%s%d.pds.lab.comail.at", name, time.Now().UnixNano()%1_000_000)
	body, _ := json.Marshal(map[string]string{"handle": handle, "email": strings.ReplaceAll(handle, ".", "-") + "@example.com", "password": password})
	response, err := http.Post(pdsOrigin+"/xrpc/com.atproto.server.createAccount", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, _ := io.ReadAll(response.Body)
	var account struct{ DID string }
	if json.Unmarshal(data, &account) != nil || account.DID == "" {
		t.Fatalf("create account: %s %s", response.Status, data)
	}
	return member{account.DID, handle}
}

var olderMembers []struct{ DID, Handle string }

// olderMember takes an account that an older PDS made, once its DID has the key
// for Spaces.
func olderMember(t *testing.T) member {
	t.Helper()
	if olderMembers == nil {
		data, err := os.ReadFile(os.Getenv("MEMBERS"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &olderMembers); err != nil {
			t.Fatal(err)
		}
	}
	if len(olderMembers) == 0 {
		t.Fatal("no more older accounts, see lab/older.mjs")
	}
	m := member{olderMembers[0].DID, olderMembers[0].Handle}
	olderMembers = olderMembers[1:]
	for until := time.Now().Add(30 * time.Second); time.Now().Before(until); time.Sleep(200 * time.Millisecond) {
		response, err := http.Get("https://plc.directory/" + m.did)
		if err != nil {
			t.Fatal(err)
		}
		document, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if bytes.Contains(document, []byte("#atproto_kem")) {
			return m
		}
	}
	t.Fatal("the PDS did not publish the key for Spaces")
	return m
}

func newVault(t *testing.T) *authvault.Store {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(directory, "vault"), filepath.Join(directory, "key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vault.Close() })
	return vault
}

func newKey(t *testing.T) atcrypto.PrivateKey {
	t.Helper()
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

type visit struct {
	Back, Stuck, At string
	Screens         int
	Consent         []string
}

// allow does what a member does at their PDS, until the browser is back
// at an address that starts with comail. It fails when the member sees more than one
// permission screen.
func allow(t *testing.T, address string, m member, comail string) url.Values {
	t.Helper()
	picture := filepath.Join(os.Getenv("OUT"), strings.NewReplacer("/", "-", " ", "-").Replace(t.Name()))
	command := exec.Command("node", filepath.Join(os.Getenv("LAB"), "approve.mjs"), address, m.handle, picture, comail)
	command.Stderr = os.Stderr
	output, err := command.Output()
	var seen visit
	if err != nil || json.Unmarshal(output, &seen) != nil {
		t.Fatalf("browser: %v %s", err, output)
	}
	if seen.Back == "" {
		t.Fatalf("the PDS did not send the member back. It showed: %s (%s)", seen.Stuck, seen.At)
	}
	if seen.Screens != 1 {
		t.Errorf("the member saw %d permission screens, want 1", seen.Screens)
	}
	back, err := url.Parse(seen.Back)
	if err != nil {
		t.Fatal(err)
	}
	if failure := back.Query().Get("error"); failure != "" {
		t.Fatalf("the PDS refused: %s: %s", failure, back.Query().Get("error_description"))
	}
	return back.Query()
}

func newInbox(t *testing.T, m member) *oauthclient.Manager {
	t.Helper()
	manager, err := oauthclient.NewInboxLogin(oauthclient.Config{
		DID: m.did, Origin: pdsOrigin, SpaceKey: "primary", ClientID: inboxOrigin + "/oauth/client/lab-old/steady.json",
		CallbackURL: inboxOrigin + "/oauth/steady/callback", ClientAssertionKey: newKey(t), ClientAssertionKeyID: "old",
		SharedInboxKey: inboxKey, StartWithSharedInbox: true,
	}, newVault(t))
	if err != nil {
		t.Fatal(err)
	}
	return manager
}

func create(ctx context.Context, m member, spaceType, key string, doer spaceprovision.Doer) (bool, error) {
	client, err := spaceprovision.New(spaceprovision.Config{Origin: pdsOrigin, DID: m.did, SpaceKey: key, SpaceType: spaceType}, doer)
	if err != nil {
		return false, err
	}
	result, err := client.Ensure(ctx)
	return result.Created, err
}

// needSpaces checks what Comail says about this PDS before it sends a member
// there. A mailbox needs Spaces, so without them there is nothing to sign in to.
func needSpaces(t *testing.T) {
	t.Helper()
	err := newInbox(t, member{did: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}).CheckSpacesSupport(t.Context())
	if os.Getenv("NO_SPACES") == "" {
		if err != nil {
			t.Fatal("Comail says that this PDS has no Spaces: ", err)
		}
		return
	}
	if !errors.Is(err, spaceprovision.ErrUnsupported) {
		t.Fatalf("Comail does not see that this PDS has no Spaces: %v", err)
	}
	t.Skip("this PDS has no Spaces, and Comail sees that")
}

// TestInboxSignIn signs in to webmail, for Mail alone and for every app at once,
// and then opens each app that the member allowed.
func TestInboxSignIn(t *testing.T) {
	needSpaces(t)
	apps := []struct {
		resource       oauthclient.InboxResource
		spaceType, key string
	}{
		{oauthclient.InboxCalendar, calendar.CanonicalSpaceType, "primary"},
		{oauthclient.InboxContacts, contacts.SpaceType, "personal"},
		{oauthclient.InboxFiles, fileauthority.PersonalSpaceType, "private"},
	}
	for _, test := range []struct {
		name    string
		options oauthclient.LoginOptions
	}{
		{"mail", oauthclient.LoginOptions{}},
		{"mail and settings", oauthclient.LoginOptions{Settings: true}},
		{"all apps", oauthclient.LoginOptions{Apps: true}},
		{"all apps and settings", oauthclient.LoginOptions{Apps: true, Settings: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			m := newMember(t, "inbox")
			manager := newInbox(t, m)
			started, err := manager.StartWithOptions(t.Context(), test.options)
			if err != nil {
				t.Fatal(err)
			}
			session, err := manager.Finish(t.Context(), allow(t, started.AuthorizationURL, m, inboxOrigin+"/oauth/"))
			if err != nil {
				t.Fatal("Comail refused the sign-in: ", err)
			}
			id := session.Data.SessionID
			setups := make(chan error, 5)
			for range cap(setups) {
				go func() { setups <- manager.EnsureInboxMailbox(t.Context(), id) }()
			}
			for range cap(setups) {
				if err := <-setups; err != nil {
					t.Error("create the mailbox: ", err)
				}
			}
			if mail, err := manager.AcquireInboxDoer(t.Context(), id, oauthclient.InboxMail); err != nil {
				t.Error("the mailbox is not allowed: ", err)
			} else {
				if made, err := create(t.Context(), m, mailbox.MailboxSpaceType, "primary", mail); err != nil || made {
					t.Errorf("open the mailbox that exists: made another = %t, %v", made, err)
				}
				mail.Close()
			}
			if test.options.Settings {
				doer, err := manager.AcquireInboxDoer(t.Context(), id, oauthclient.InboxSettings)
				if err != nil {
					t.Error("settings are not allowed: ", err)
				} else {
					store := settings.Store{DID: m.did, Origin: pdsOrigin, Key: settings.Webmail}
					if revision, err := store.Save(t.Context(), doer, `{"theme":"dark"}`, ""); err != nil {
						t.Error("save settings: ", err)
					} else if saved, err := store.Read(t.Context(), doer); err != nil || saved.Revision != revision {
						t.Error("read settings back: ", err)
					}
					doer.Close()
				}
			}
			for _, app := range apps {
				if !test.options.Apps {
					break
				}
				doer, err := manager.AcquireInboxDoer(t.Context(), id, app.resource)
				if err != nil {
					t.Errorf("%s would ask the member again: %v", app.resource, err)
					continue
				}
				for _, first := range []bool{true, false} {
					if made, err := create(t.Context(), m, app.spaceType, app.key, doer); err != nil || made != first {
						t.Errorf("%s: create its Space once: made = %t, want %t, %v", app.resource, made, first, err)
					}
				}
				doer.Close()
			}
			if err := manager.RevokeAndDelete(t.Context(), id); err != nil {
				t.Error("sign out: ", err)
			}
		})
	}
}

// TestAppSignIn signs in to one app on its own, with the client that Mail uses. So
// the member sees only inbox.comail.at. Older sessions still use the app's client.
func TestAppSignIn(t *testing.T) {
	needSpaces(t)
	personal := func(kind string) func(oauthclient.Config, oauth.ClientAuthStore) (*oauthclient.Manager, error) {
		return func(config oauthclient.Config, store oauth.ClientAuthStore) (*oauthclient.Manager, error) {
			return oauthclient.NewPersonalAccount(config, kind, store)
		}
	}
	for _, app := range []struct {
		name, key, namespace string
		new                  func(oauthclient.Config, oauth.ClientAuthStore) (*oauthclient.Manager, error)
		open                 func(*oauthclient.Manager, context.Context, string) error
	}{
		{"calendar", "primary", calendar.CanonicalSpaceType, oauthclient.NewCalendarAccount, (*oauthclient.Manager).EnsureCalendar},
		{"contacts", "personal", "", personal("contacts"), (*oauthclient.Manager).EnsurePersonalSpace},
		{"files", "private", "", personal("files"), (*oauthclient.Manager).EnsurePersonalSpace},
	} {
		t.Run(app.name, func(t *testing.T) {
			m := newMember(t, app.name)
			manager, err := app.new(oauthclient.Config{
				DID: m.did, Origin: pdsOrigin, SpaceKey: app.key, CalendarNamespace: app.namespace,
				ClientID:       inboxOrigin + "/oauth/" + app.name + "/client/lab/metadata.json",
				CallbackURL:    inboxOrigin + "/oauth/" + app.name + "/callback/lab",
				SharedInboxKey: inboxKey, StartWithSharedInbox: true,
			}, newVault(t))
			if err != nil {
				t.Fatal(err)
			}
			publish(manager.ClientMetadata())
			started, err := manager.StartDetailed(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !started.SharedApp {
				t.Error("the PDS refused the client that Mail uses, so the member sees a long address")
			}
			session, err := manager.Finish(t.Context(), allow(t, started.AuthorizationURL, m, inboxOrigin+"/oauth/"))
			if err != nil {
				t.Fatal("Comail refused the sign-in: ", err)
			}
			if err := app.open(manager, t.Context(), session.Data.SessionID); err != nil {
				t.Error("create its Space: ", err)
			}
			if err := manager.RevokeAndDelete(t.Context(), session.Data.SessionID); err != nil {
				t.Error("sign out: ", err)
			}
		})
	}
}
