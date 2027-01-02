package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atmospheremail"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
)

const secondAccountDID = "did:plc:cccccccccccccccccccccccc"

// atmailBridgePDS plays one host with several members.
type atmailBridgePDS struct {
	spaces  map[string]bool // wire URI to open
	records map[string]json.RawMessage
	fail    string
	steps   []string
}

func (p *atmailBridgePDS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	endpoint := r.URL.Path[strings.LastIndexAny(r.URL.Path, "./")+1:]
	p.steps = append(p.steps, endpoint)
	w.Header().Set("DPoP-Nonce", "synthetic-nonce")
	var input struct {
		SKey, Space, Repo string
		Policy            struct{ PublicWrite bool }
		Record            json.RawMessage
	}
	body, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(body, &input)
	// The access token names the member here.
	member := strings.TrimPrefix(r.Header.Get("Authorization"), "DPoP ")
	space := r.URL.Query().Get("space")
	refuse := func(name string) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"` + name + `"}`))
	}
	switch {
	case endpoint == p.fail:
		w.WriteHeader(http.StatusBadGateway)
	case endpoint == "createSpace":
		space = "at:space/" + member + "/network.atmail.mailbox/" + input.SKey
		if _, exists := p.spaces[space]; exists {
			refuse("SpaceAlreadyExists")
			return
		}
		p.spaces[space] = true
		_, _ = w.Write([]byte(`{"space":"` + space + `"}`))
	case endpoint == "updateSpace":
		if _, exists := p.spaces[input.Space]; !exists {
			refuse("SpaceNotFound")
			return
		}
		p.spaces[input.Space] = input.Policy.PublicWrite
		_, _ = w.Write([]byte(`{}`))
	case endpoint == "getSpace":
		_, _ = fmt.Fprintf(w, `{"space":%q,"policy":{"$type":"com.atproto.memberspace.policy","publicWrite":%v}}`, space, p.spaces[space])
	case endpoint == "listMembers":
		_, _ = w.Write([]byte(`{"members":[]}`))
	case endpoint == "putRecord":
		p.records[input.Repo] = input.Record
		_, _ = fmt.Fprintf(w, `{"uri":"at://%s/network.atmail.declaration/self","cid":"bafyreietzndxxutrhpjdi5okdjejpm6yigatzomjb3pjyukv5iktqqrp6u"}`, input.Repo)
	case endpoint == "deleteRecord":
		delete(p.records, input.Repo)
		_, _ = w.Write([]byte(`{}`))
	case endpoint == "getRecord":
		repo := r.URL.Query().Get("repo")
		if p.records[repo] == nil {
			refuse("RecordNotFound")
			return
		}
		_, _ = fmt.Fprintf(w, `{"uri":"at://%s/network.atmail.declaration/self","cid":"bafyreietzndxxutrhpjdi5okdjejpm6yigatzomjb3pjyukv5iktqqrp6u","value":%s}`, repo, p.records[repo])
	case endpoint == "revoke":
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (p *atmailBridgePDS) mailbox(did string) string {
	var record struct{ Mailbox string }
	_ = json.Unmarshal(p.records[did], &record)
	return record.Mailbox
}

func newAtmailBridgeFixture(t *testing.T, members ...string) ([]*atmailBridgeRuntime, *atmailBridgePDS) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	pds := &atmailBridgePDS{spaces: map[string]bool{}, records: map[string]json.RawMessage{}}
	server := httptest.NewServer(pds)
	t.Cleanup(server.Close)
	files := filesConfig{VaultFile: filepath.Join(dir, "files.vault"), VaultKeyFile: filepath.Join(dir, "files.key")}
	accounts, closeRuntime := newAtmailBridgeAccountsRuntime(dropbatBroker, files, nil, contactBuildOptions{allowHTTP: true, repoKeys: oneHost(server.URL)})
	t.Cleanup(closeRuntime)
	var runtimes []*atmailBridgeRuntime
	for _, did := range members {
		runtime := accounts.build(onboardingbroker.Account{DID: did, PDSOrigin: server.URL}).(*atmailBridgeRuntime)
		services, err := runtime.load()
		if err != nil {
			t.Fatal(err)
		}
		services.manager = allowingManager{services.manager, func(values url.Values) (*oauth.ClientSession, error) {
			key, err := atcrypto.GeneratePrivateKeyP256()
			if err != nil {
				return nil, err
			}
			data := oauth.ClientSessionData{AccountDID: syntax.DID(did), SessionID: values.Get("state"), HostURL: server.URL, AuthServerURL: server.URL,
				AuthServerTokenEndpoint: server.URL + "/oauth/token", AuthServerRevocationEndpoint: server.URL + "/oauth/revoke", AccessToken: did, RefreshToken: "synthetic-refresh",
				Scopes: slices.Clone(oauthclient.AtmailBridgeScopes()), DPoPPrivateKeyMultibase: key.Multibase()}
			for index, scope := range data.Scopes {
				data.Scopes[index] = strings.Replace(scope, "authority=self", "authority="+did, 1)
			}
			return &oauth.ClientSession{Data: &data}, services.store.SaveSession(t.Context(), data)
		}}
		runtimes = append(runtimes, runtime)
	}
	return runtimes, pds
}

func TestAtmailBridgeOpensOneMailboxForEachMember(t *testing.T) {
	members := []string{testAccountDID, secondAccountDID}
	runtimes, pds := newAtmailBridgeFixture(t, members...)
	for index, runtime := range runtimes {
		if joined, err := runtime.Joined(t.Context()); joined || err != nil {
			t.Fatal(joined, err)
		}
		if err := runtime.Leave(t.Context()); !errors.Is(err, atmospheremail.ErrNotJoined) {
			t.Fatal(err)
		}
		if err := runtime.Finish(t.Context(), url.Values{"state": {atmosphereMailSession('a' + byte(index))}}); err != nil {
			t.Fatal(err)
		}
	}
	first, second := pds.mailbox(members[0]), pds.mailbox(members[1])
	for index, space := range []string{first, second} {
		key, own := strings.CutPrefix(space, "at:space/"+members[index]+"/network.atmail.mailbox/")
		if !own || !strings.HasPrefix(key, "comail-") || len(key) != 23 || !pds.spaces[space] {
			t.Fatal("mailbox", space)
		}
	}
	if strings.HasSuffix(second, first[strings.LastIndex(first, "/"):]) {
		t.Fatal("two members have the same key")
	}
	var record struct {
		Versions []int
		Limits   map[string]int64
	}
	if err := json.Unmarshal(pds.records[members[0]], &record); err != nil || !slices.Equal(record.Versions, []int{1}) || record.Limits["maxTotalAttachmentBytes"] != 6<<20 {
		t.Fatal(record, err)
	}

	// Allowing it again keeps the mailbox.
	if err := runtimes[0].Finish(t.Context(), url.Values{"state": {atmosphereMailSession('c')}}); err != nil || pds.mailbox(members[0]) != first {
		t.Fatal(err, pds.mailbox(members[0]))
	}
	// While the record can't be removed, the member can try to leave again.
	pds.fail = "deleteRecord"
	if err := runtimes[0].Leave(t.Context()); err == nil || pds.records[members[0]] == nil {
		t.Fatal("a record that is still public was left behind", err)
	}
	pds.fail = ""
	if err := runtimes[0].Leave(t.Context()); err != nil || pds.spaces[first] || pds.records[members[0]] != nil {
		t.Fatal("still open", err)
	}
	if joined, err := runtimes[0].Joined(t.Context()); joined || err != nil {
		t.Fatal(joined, err)
	}
	// The other member notices nothing.
	if joined, err := runtimes[1].Joined(t.Context()); !joined || err != nil || !pds.spaces[second] {
		t.Fatal(joined, err)
	}
	// Joining again opens the same mailbox.
	if err := runtimes[0].Finish(t.Context(), url.Values{"state": {atmosphereMailSession('d')}}); err != nil || pds.mailbox(members[0]) != first || !pds.spaces[first] {
		t.Fatal(err, pds.mailbox(members[0]))
	}
}

func TestAtmailBridgeClosesItsMailboxWhateverTheRecordSays(t *testing.T) {
	const record = `{"$type":"network.atmail.declaration","versions":%s,"mailbox":"at:space/` + testAccountDID + `/network.atmail.mailbox/other-app"}`
	for name, other := range map[string]string{"another app": fmt.Sprintf(record, "[1]"), "a later version": fmt.Sprintf(record, "[2]"), "a broken record": `{"$type":"network.atmail.declaration"}`, "no record": ""} {
		runtimes, pds := newAtmailBridgeFixture(t, testAccountDID)
		own := runtimes[0]
		if err := own.Finish(t.Context(), url.Values{"state": {atmosphereMailSession('a')}}); err != nil {
			t.Fatal(err)
		}
		mailbox := pds.mailbox(testAccountDID)
		delete(pds.records, testAccountDID)
		if other != "" {
			pds.records[testAccountDID] = json.RawMessage(other)
		}
		// The broker started again, so it only knows what the host tells it.
		own.remember("")
		if joined, err := own.Joined(t.Context()); err != nil || joined != (name == "another app") {
			t.Error(name, joined, err)
		}
		if err := own.Leave(t.Context()); err != nil || pds.spaces[mailbox] || string(pds.records[testAccountDID]) != other {
			t.Error(name, "was not left alone, or the mailbox is still open", err, pds.spaces, string(pds.records[testAccountDID]))
		}
	}
}

func TestAtmailBridgeDoesNotReplaceARecordItCannotRead(t *testing.T) {
	runtimes, pds := newAtmailBridgeFixture(t, testAccountDID)
	const record = `{"$type":"network.atmail.declaration","versions":[2],"mailbox":"at:space/` + testAccountDID + `/network.atmail.mailbox/other-app"}`
	pds.records[testAccountDID] = json.RawMessage(record)
	if err := runtimes[0].Finish(t.Context(), url.Values{"state": {atmosphereMailSession('a')}}); err == nil || string(pds.records[testAccountDID]) != record {
		t.Fatal("the record was replaced", err)
	}
	// Nothing is left over, so the member is not stuck.
	if joined, err := runtimes[0].Joined(t.Context()); joined || err != nil || !slices.Contains(pds.steps, "revoke") {
		t.Fatal(joined, err, pds.steps)
	}
	if err := runtimes[0].Leave(t.Context()); !errors.Is(err, atmospheremail.ErrNotJoined) {
		t.Fatal(err)
	}
}

func TestAtmailBridgeSharesTheMailboxOfAnotherApp(t *testing.T) {
	runtimes, pds := newAtmailBridgeFixture(t, testAccountDID)
	const theirs = "at:space/" + testAccountDID + "/network.atmail.mailbox/other-app"
	pds.spaces[theirs] = true
	pds.records[testAccountDID] = json.RawMessage(`{"$type":"network.atmail.declaration","versions":[1],"mailbox":"` + theirs + `"}`)
	if err := runtimes[0].Finish(t.Context(), url.Values{"state": {atmosphereMailSession('a')}}); err != nil || pds.mailbox(testAccountDID) != theirs || len(pds.spaces) != 1 {
		t.Fatal("the mailbox was replaced", err, pds.spaces)
	}
	// Leaving does not touch what the other app needs.
	record := string(pds.records[testAccountDID])
	if err := runtimes[0].Leave(t.Context()); err != nil || !pds.spaces[theirs] || string(pds.records[testAccountDID]) != record {
		t.Fatal("the other app lost its mailbox", err, pds.spaces)
	}
	if err := runtimes[0].Finish(t.Context(), url.Values{"state": {atmosphereMailSession('b')}}); err != nil || string(pds.records[testAccountDID]) != record {
		t.Fatal("the record of the other app changed", err)
	}
	// Another app can also take the record away. Comail then stops, and can start again.
	delete(pds.records, testAccountDID)
	runtimes[0].ownTime = time.Now().Add(-time.Hour)
	if joined, err := runtimes[0].Joined(t.Context()); joined || err != nil {
		t.Fatal(joined, err)
	}
	if _, _, err := runtimes[0].Senders(t.Context(), ""); !errors.Is(err, atmospheremail.ErrNotJoined) {
		t.Fatal(err)
	}
	if err := runtimes[0].Leave(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestAtmailBridgeThatFailsLeavesNothingOpen(t *testing.T) {
	for _, fail := range []string{"createSpace", "putRecord"} {
		runtimes, pds := newAtmailBridgeFixture(t, testAccountDID)
		pds.fail = fail
		if err := runtimes[0].Finish(t.Context(), url.Values{"state": {atmosphereMailSession('a')}}); err == nil {
			t.Fatal(fail, "was not noticed")
		}
		for space, open := range pds.spaces {
			if open {
				t.Error("still open", space)
			}
		}
		if joined, err := runtimes[0].Joined(t.Context()); joined || err != nil || len(pds.records) != 0 || !slices.Contains(pds.steps, "revoke") {
			t.Error(fail, joined, err, pds.steps)
		}
	}
}

func TestAtmailBridgeNeedsAMemberWhoJoinedAndARecipient(t *testing.T) {
	runtimes, pds := newAtmailBridgeFixture(t, testAccountDID)
	letter := atmospheremail.LetterDelivery{Recipient: secondAccountDID, CreatedAt: time.Now()}
	if err := runtimes[0].SendLetter(t.Context(), letter); !errors.Is(err, atmospheremail.ErrNotJoined) {
		t.Error(err)
	}
	if err := runtimes[0].Finish(t.Context(), url.Values{"state": {atmosphereMailSession('a')}}); err != nil {
		t.Fatal(err)
	}
	if err := runtimes[0].SendLetter(t.Context(), letter); !errors.Is(err, atmospheremail.ErrNoMailbox) {
		t.Error(err)
	}
	// A broken record does not get better by another try.
	pds.records[secondAccountDID] = json.RawMessage(`{"$type":"network.atmail.declaration"}`)
	if err := runtimes[0].SendLetter(t.Context(), letter); !errors.Is(err, atmospheremail.ErrNoMailbox) {
		t.Error(err)
	}
	if err := runtimes[0].SendLetter(context.Background(), atmospheremail.LetterDelivery{Recipient: secondAccountDID}); !errors.Is(err, atmospheremail.ErrInvalid) {
		t.Error(err)
	}
	if atmailBridgeProfile("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa") != "bYrgoQ-0b6vle_MbTI-S6AoRUdQ6dmpB3JKlYokcBVw" {
		t.Error("profile contract with Inbox changed")
	}
}
