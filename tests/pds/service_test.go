//go:build pdslab

package pds

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendarapi"
	"github.com/comail-atproto/space-host/internal/contactapi"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/settings"
	"github.com/comail-atproto/space-host/internal/settingsapi"
	"github.com/golang-jwt/jwt/v5"
)

const (
	listen       = "127.0.0.1:39095"
	relayToken   = "lab-relay-token-lab-relay-token"
	mailToken    = "lab-mail-token-lab-mail-token-0"
	inboxSending = "lab-inbox-sending-lab-inbox-sending"
	relaySending = "lab-relay-sending-lab-relay-sending"
)

// service is the real Space Host program, set up as in production. The test
// takes the place of Inbox.
type service struct {
	directory string
	inbox     ed25519.PrivateKey
	command   *exec.Cmd
}

func newService(t *testing.T) *service {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	file := func(name string) string { return filepath.Join(directory, name) }
	for name, value := range map[string]string{
		"relay": relayToken, "mail": mailToken, "inbox-sending": inboxSending, "relay-sending": relaySending,
		"inbox-key":    inboxKey.(*atcrypto.PrivateKeyP256).Multibase(),
		"calendar.pub": base64.RawURLEncoding.EncodeToString(public),
		"contacts.pub": base64.RawURLEncoding.EncodeToString(public),
		"files.pub":    base64.RawURLEncoding.EncodeToString(public),
	} {
		if err := os.WriteFile(file(name), []byte(value+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	app := func(name, epoch string, more map[string]any) map[string]any {
		config := map[string]any{
			"enabled": true, "perAccount": true, "epoch": epoch, "inboxIssuer": inboxOrigin, "returnUrl": inboxOrigin + "/en/" + name,
			"inboxAssertionPublicKeyFile": file(name + ".pub"), "vaultFile": file(name + ".vault"), "vaultKeyFile": file(name + ".key"),
		}
		for key, value := range more {
			config[key] = value
		}
		return config
	}
	config, err := json.Marshal(map[string]any{
		"enabled": true, "listen": listen, "brokerOrigin": inboxOrigin, "returnUrl": inboxOrigin + "/webmail/login",
		"relayTokenFile": file("relay"), "authorityEnabled": true, "authorityTokenFile": file("mail"),
		"submissionInboxTokenFile": file("inbox-sending"), "submissionRelayTokenFile": file("relay-sending"),
		"inboxLoginEnabled": true, "inboxSharedOAuthKeyFile": file("inbox-key"),
		"vaultFile": file("vault"), "vaultKeyFile": file("vault-key"), "plcOrigin": "https://plc.directory",
		"proofTimeoutSeconds": 30, "shutdownSeconds": 10, "accounts": []any{},
		"calendar": app("calendar", officialspaces.CalendarPinnedEpoch, map[string]any{"timestampedWrites": true}),
		"contacts": app("contacts", contacts.PinnedEpoch, nil),
		"files": app("files", officialspaces.FilePersonalPinnedEpoch, map[string]any{
			"hierarchyWrites": true, "privateByteTransportQualified": true,
			"privateByteQualifications": []any{map[string]any{"origin": pdsOrigin, "epoch": officialspaces.FilePersonalPinnedEpoch}},
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file("config.json"), config, 0o600); err != nil {
		t.Fatal(err)
	}
	s := &service{directory: directory, inbox: private}
	s.start(t)
	t.Cleanup(func() { s.stop(t) })
	return s
}

func (s *service) start(t *testing.T) {
	t.Helper()
	log, err := os.OpenFile(filepath.Join(os.Getenv("OUT"), "service.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	s.command = exec.Command(filepath.Join(os.Getenv("LAB"), "spaces-broker"), "--config", filepath.Join(s.directory, "config.json"))
	s.command.Env = append(os.Environ(), "COMAIL_INBOX_SHARED_OAUTH=1")
	s.command.Stdout, s.command.Stderr = log, log
	if err := s.command.Start(); err != nil {
		t.Fatal(err)
	}
	for until := time.Now().Add(20 * time.Second); time.Now().Before(until); time.Sleep(100 * time.Millisecond) {
		if response, err := http.Get("http://" + listen + "/healthz"); err == nil {
			_ = response.Body.Close()
			return
		}
	}
	t.Fatal("Space Host did not start, see service.log")
}

func (s *service) stop(t *testing.T) {
	t.Helper()
	if s.command == nil {
		return
	}
	_ = s.command.Process.Signal(syscall.SIGTERM)
	_ = s.command.Wait()
	s.command = nil
}

// browserFront passes everything but the test's own documents on to Space Host,
// as the web server of inbox.comail.at does.
func browserFront() http.Handler {
	target, _ := url.Parse("http://" + listen)
	return &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(target)
		r.Out.Host = r.In.Host
	}}
}

// call sends one request as Inbox or Relay does, and decodes the answer.
func (s *service) call(method, target, token string, headers map[string]string, input, output any) error {
	var body []byte
	if input != nil {
		var err error
		if body, err = json.Marshal(input); err != nil {
			return err
		}
	}
	return s.send(method, target, token, headers, body, output)
}

func (s *service) send(method, target, token string, headers map[string]string, body []byte, output any) error {
	request, err := http.NewRequest(method, "http://"+listen+target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Host = strings.TrimPrefix(inboxOrigin, "https://")
	request.Header.Set("Authorization", "Bearer "+token)
	if len(body) > 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusCreated {
		return fmt.Errorf("%s %s: %s %.300s", method, target, response.Status, data)
	}
	if raw, ok := output.(*[]byte); ok {
		*raw = data
		return nil
	}
	if output == nil {
		return nil
	}
	return json.Unmarshal(data, output)
}

// signIn opens the mailbox of a member, new or not, and returns its address.
func (s *service) signIn(t *testing.T, m member) authorityv3.Target {
	t.Helper()
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	digest := sha256.Sum256(secret)
	encode := base64.RawURLEncoding.EncodeToString
	var started struct{ AuthorizationURL string }
	if err := s.call(http.MethodPost, "/v1/onboarding/start", relayToken, nil, map[string]any{
		"version": 2, "did": m.did, "handle": m.handle, "pdsOrigin": pdsOrigin, "loginChallenge": encode(digest[:]), "apps": true, "settings": true,
	}, &started); err != nil {
		t.Fatal("start the sign-in: ", err)
	}
	allow(t, started.AuthorizationURL, m, inboxOrigin+"/webmail/")
	var done struct{ AuthorityTarget authorityv3.Target }
	if err := s.call(http.MethodPost, "/v1/onboarding/start", relayToken, nil, map[string]any{
		"version": 2, "did": m.did, "pdsOrigin": pdsOrigin, "loginNonce": encode(secret),
	}, &done); err != nil {
		t.Fatal("finish the sign-in: ", err)
	}
	return done.AuthorityTarget
}

// asInbox signs a request for one app of a member, as Inbox does.
func (s *service) asInbox(m member, app, spaceType, key, epoch, audience, method, target string, more jwt.MapClaims, input, output any) error {
	var body []byte
	if input != nil {
		var err error
		if body, err = json.Marshal(input); err != nil {
			return err
		}
	}
	space := "at://" + m.did + "/space/" + spaceType + "/" + key
	profile := sha256.Sum256([]byte(app + "-account-v1\x00" + space + "\x00owner-data"))
	digest := sha256.Sum256(body)
	now := time.Now()
	claims := jwt.MapClaims{
		"iss": inboxOrigin, "sub": m.did, "aud": []string{audience}, "iat": now.Unix(), "exp": now.Add(45 * time.Second).Unix(), "jti": rand.Text(),
		"space_uri": space, "owner_did": m.did, "epoch": epoch, "profile_id": base64.RawURLEncoding.EncodeToString(profile[:]),
		"method": method, "request_target": target, "body_sha256": hex.EncodeToString(digest[:]),
	}
	for name, value := range more {
		claims[name] = value
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(s.inbox)
	if err != nil {
		return err
	}
	return s.send(method, target, token, nil, body, output)
}

// TestSpaceHost signs a new member in to the running service and then uses the
// mailbox and every app.
func TestSpaceHost(t *testing.T) {
	needSpaces(t)
	s := newService(t)
	m := newMember(t, "member")
	target := s.signIn(t, m)
	if t.Failed() {
		t.FailNow()
	}
	mail := func(path, token string, headers map[string]string, input map[string]any, output any) error {
		input["version"], input["target"] = 3, target
		return s.call(http.MethodPost, "/authority/v3/"+path, token, headers, input, output)
	}
	store := func(key, folder, role, raw string) error {
		return mail("messages/store", mailToken, nil, map[string]any{
			"recipientDid": m.did, "message": map[string]any{"raw": []byte(raw)},
			"placement": map[string]any{"sourceKey": key, "folders": []any{map[string]any{"sourceKey": "role:" + role, "name": folder, "role": role}}, "keywords": []string{}},
		}, nil)
	}
	message := func(subject string) (authorityv3.MessageVersion, error) {
		var all struct{ Snapshot authorityv3.Snapshot }
		if err := mail("snapshot", mailToken, nil, map[string]any{}, &all); err != nil {
			return authorityv3.MessageVersion{}, err
		}
		for _, found := range all.Snapshot.Messages {
			if bytes.Contains(found.Raw, []byte("Subject: "+subject+"\r\n")) {
				return found, nil
			}
		}
		return authorityv3.MessageVersion{}, fmt.Errorf("%q is not in the mailbox", subject)
	}
	const received = "From: friend@example.com\r\nTo: member@example.com\r\nSubject: hello\r\n\r\nA mail to read.\r\n"
	const sent = "From: member@example.com\r\nTo: friend@example.com\r\nSubject: answer\r\n\r\nA mail to send.\r\n"

	t.Run("receive and read mail", func(t *testing.T) {
		if err := store("lab-received", "Inbox", "inbox", received); err != nil {
			t.Fatal(err)
		}
		if found, err := message("hello"); err != nil {
			t.Fatal(err)
		} else if string(found.Raw) != received {
			t.Fatal("the mail changed")
		}
	})
	t.Run("send mail", func(t *testing.T) {
		if err := store("lab-sent", "Sent", "sent", sent); err != nil {
			t.Fatal(err)
		}
		found, err := message("answer")
		if err != nil {
			t.Fatal(err)
		}
		var queued struct{ Result authorityv3.SubmissionState }
		if err := mail("submissions/intent", inboxSending, nil, map[string]any{
			"operationId": "lab-send-1", "logicalMessageId": found.LogicalMessageID, "fingerprint": found.Fingerprint,
			"sender": "member@example.com", "recipients": []string{"friend@example.com"},
		}, &queued); err != nil {
			t.Fatal("Inbox could not queue it: ", err)
		}
		claim := map[string]any{
			"operationId": "lab-send-1", "requestDigest": queued.Result.RequestDigest, "attempt": 1,
			"claimToken": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), "recipients": []string{"friend@example.com"},
		}
		if err := mail("submissions/claim", relaySending, nil, claim, nil); err != nil {
			t.Fatal("Relay could not claim it: ", err)
		}
		delete(claim, "recipients")
		var taken struct{ Raw []byte }
		if err := mail("submissions/message", relaySending, nil, claim, &taken); err != nil || string(taken.Raw) != sent {
			t.Fatal("Relay could not read it: ", err)
		}
		claim["outcomes"] = []authorityv3.SubmissionRecipientOutcome{{Recipient: "friend@example.com", Status: "accepted", SMTPCode: 250}}
		var delivered struct{ Result authorityv3.SubmissionState }
		if err := mail("submissions/result", relaySending, nil, claim, &delivered); err != nil || len(delivered.Result.PendingRecipients) != 0 {
			t.Fatal("Relay could not save the result: ", delivered.Result.Status, err)
		}
	})
	t.Run("calendar", func(t *testing.T) {
		// Space Host picks the calendar. Inbox asks for it first.
		var at struct{ SpaceURI, CalendarID, Epoch, ProfileID string }
		if err := s.asInbox(m, "calendar", "", "", "", calendarapi.DiscoveryAudience, http.MethodGet, calendarapi.DiscoveryPath, nil, nil, &at); err != nil {
			t.Fatal(err)
		}
		calendar := func(method, target string, input, output any) error {
			return s.asInbox(m, "calendar", "", "", at.Epoch, calendarapi.CalendarAudience, method, target,
				jwt.MapClaims{"calendar_id": at.CalendarID, "space_uri": at.SpaceURI, "profile_id": at.ProfileID}, input, output)
		}
		if err := calendar(http.MethodPost, "/calendar/api/v1/events", map[string]any{"requestId": "lab-create-event-1", "event": map[string]any{
			"title": "Lunch", "description": "", "start": "2030-03-04T12:00:00", "timeZone": "America/New_York", "duration": "PT1H", "showWithoutTime": false,
		}}, nil); err != nil {
			t.Fatal(err)
		}
		var events []byte
		if err := calendar(http.MethodGet, "/calendar/api/v1/events", nil, &events); err != nil || !bytes.Contains(events, []byte("Lunch")) {
			t.Fatalf("the event is not there: %v %.300s", err, events)
		}
	})
	t.Run("contacts", func(t *testing.T) {
		people := func(method, target string, input, output any) error {
			return s.asInbox(m, "contacts", contacts.SpaceType, "personal", contacts.PinnedEpoch, contactapi.ContactsAudience, method, target,
				jwt.MapClaims{"address_book_id": "personal"}, input, output)
		}
		var book contactapi.ContactBook
		if err := people(http.MethodGet, "/contacts/api/v1/book", nil, &book); err != nil {
			t.Fatal(err)
		}
		const id = "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d"
		if err := people(http.MethodPost, "/contacts/api/v1/apply", map[string]any{"requestId": "lab-create-contact-1", "baseState": book.State, "operation": "create", "contactId": id,
			"card": map[string]any{"@type": "Card", "version": "1.0", "uid": id, "name": map[string]any{"full": "Lab Friend"}}}, nil); err != nil {
			t.Fatal(err)
		}
		if err := people(http.MethodGet, "/contacts/api/v1/book", nil, &book); err != nil || len(book.Contacts) != 1 || !bytes.Contains(book.Contacts[0].Card, []byte("Lab Friend")) {
			t.Fatalf("the contact is not there: %v %+v", err, book)
		}
	})
	t.Run("files", func(t *testing.T) {
		files := func(method, target string, input, output any) error {
			return s.asInbox(m, "files", fileauthority.PersonalSpaceType, "private", officialspaces.FilePersonalPinnedEpoch, fileapi.FilesAudience, method, target, nil, input, output)
		}
		id := fileauthority.StableFileID(m.did, "lab-file-1")
		if err := files(http.MethodPost, "/files/api/v1/put", map[string]any{
			"fileId": id, "operationId": fileauthority.StableOperationID(id, "put"), "name": "note.txt", "mimeType": "text/plain", "bytes": []byte("a small file"), "parents": []string{},
		}, nil); err != nil {
			t.Fatal(err)
		}
		var inventory fileapi.Inventory
		if err := files(http.MethodGet, "/files/api/v1/inventory", nil, &inventory); err != nil || len(inventory.Files) != 1 {
			t.Fatalf("the file is not there: %v %+v", err, inventory)
		}
		var data []byte
		if err := files(http.MethodPost, "/files/api/v1/download", map[string]any{"fileId": id, "revisionId": inventory.Files[0].RevisionID}, &data); err != nil || string(data) != "a small file" {
			t.Fatalf("download: %v %q", err, data)
		}
	})
	t.Run("settings", func(t *testing.T) {
		saved := func(route string, input, output any) error {
			return s.asInbox(m, "settings", settings.SpaceType, settings.SpaceKey, settingsapi.Epoch, settingsapi.Audience, http.MethodPost, settingsapi.Prefix+route, nil, input, output)
		}
		if err := saved("save", map[string]any{"settings": `{"theme":"dark"}`, "revision": ""}, nil); err != nil {
			t.Fatal(err)
		}
		var document settings.Document
		if err := saved("read", map[string]any{}, &document); err != nil || !strings.Contains(document.Settings, "dark") {
			t.Fatal("the settings are not there: ", document, err)
		}
	})
	t.Run("stay signed in", func(t *testing.T) {
		// After a restart and with an access token that the PDS no longer takes,
		// Space Host must renew the token without the member.
		s.stop(t)
		before := s.breakAccessToken(t, m)
		s.start(t)
		if _, err := message("hello"); err != nil {
			t.Fatal(err)
		}
		if after := s.accessToken(t, m); before == after {
			t.Fatal("the PDS took a broken access token")
		}
	})
	t.Run("sign in again", func(t *testing.T) {
		if again := s.signIn(t, m); again != target {
			t.Fatal("the mailbox moved")
		}
		if _, err := message("hello"); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("sign out", func(t *testing.T) {
		if err := s.call(http.MethodPost, "/v1/onboarding/revoke", relayToken, nil, map[string]any{"version": 1, "did": m.did}, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := message("hello"); err == nil {
			t.Fatal("the mailbox still opens")
		}
	})
}

// session returns the vault and the member's saved sign-in.
func (s *service) session(t *testing.T, m member) (*authvault.Store, *oauth.ClientSessionData) {
	t.Helper()
	vault, err := authvault.Open(filepath.Join(s.directory, "vault"), filepath.Join(s.directory, "vault-key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vault.Close() })
	name := sha256.Sum256([]byte("ready\x00" + m.did))
	record, err := vault.GetRecord(t.Context(), "ready:"+hex.EncodeToString(name[:]))
	if err != nil {
		t.Fatal(err)
	}
	var ready struct{ SessionID string }
	if err := json.Unmarshal(record, &ready); err != nil {
		t.Fatal(err)
	}
	session, err := vault.GetSession(t.Context(), syntax.DID(m.did), ready.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	return vault, session
}

func (s *service) accessToken(t *testing.T, m member) string {
	t.Helper()
	_, session := s.session(t, m)
	return session.AccessToken
}

func (s *service) breakAccessToken(t *testing.T, m member) string {
	t.Helper()
	vault, session := s.session(t, m)
	session.AccessToken = session.AccessToken[:len(session.AccessToken)-8] + "AAAAAAAA"
	if err := vault.SaveSession(t.Context(), *session); err != nil {
		t.Fatal(err)
	}
	return session.AccessToken
}
