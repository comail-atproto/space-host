package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cidlib "github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"

	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

const movedTestDID = "did:plc:rfwhywgeym2ek7ioeyxkvsn6"

var movedPrivateText = []string{movedTestDID, "SECRET-SUBJECT", "SECRET-BODY", "secret-sender@example.test", "127.0.0.1"}

func movedAssertPrivate(t *testing.T, output string) {
	t.Helper()
	for _, private := range movedPrivateText {
		if strings.Contains(output, private) {
			t.Fatalf("output leaked %q: %s", private, output)
		}
	}
}

func TestMovedPDSCheckNamesEachStateWithoutAccountData(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		oldStatus, newStatus string
		oldServer, newServer string
		spaces               int
		spacesBody, wantLine string
	}{
		{"migrated", `{"did":"` + movedTestDID + `","active":false,"status":"deactivated"}`, `{"did":"` + movedTestDID + `","active":true}`,
			"did:web:old.example", "did:web:new.example", http.StatusUnauthorized, `{"error":"AuthMissing"}`,
			"account=1 old_repo=deactivated new_repo=active same_server=no new_spaces=supported"},
		{"renamed host without Spaces", `{"did":"` + movedTestDID + `","active":true}`, `{"did":"` + movedTestDID + `","active":true}`,
			"did:web:same.example", "did:web:same.example", http.StatusNotImplemented, `{"error":"MethodNotImplemented"}`,
			"account=1 old_repo=active new_repo=active same_server=yes new_spaces=unsupported"},
		{"gone", `{"error":"RepoNotFound","message":"SECRET-BODY"}`, `not json SECRET-BODY`,
			"", "", http.StatusBadRequest, `{"error":"InvalidRequest"}`,
			"account=1 old_repo=not_found new_repo=error same_server=unknown new_spaces=unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pds := func(status, server string) *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
						t.Errorf("check made a %s request with authorization %q", r.Method, r.Header.Get("Authorization"))
					}
					switch r.URL.Path {
					case "/xrpc/com.atproto.sync.getRepoStatus":
						if strings.Contains(status, "RepoNotFound") {
							w.WriteHeader(http.StatusBadRequest)
						}
						_, _ = w.Write([]byte(status))
					case "/xrpc/com.atproto.server.describeServer":
						if server == "" {
							w.WriteHeader(http.StatusInternalServerError)
							return
						}
						_, _ = w.Write([]byte(`{"did":"` + server + `","availableUserDomains":[]}`))
					case "/xrpc/com.atproto.space.getSpace":
						w.WriteHeader(tc.spaces)
						_, _ = w.Write([]byte(tc.spacesBody))
					default:
						t.Errorf("unexpected path %s", r.URL.Path)
					}
				}))
			}
			oldPDS, newPDS := pds(tc.oldStatus, tc.oldServer), pds(tc.newStatus, tc.newServer)
			defer oldPDS.Close()
			defer newPDS.Close()
			plan := movedPDSPlan{Accounts: []movedPDSMember{{DID: movedTestDID, OldOrigin: oldPDS.URL, NewOrigin: newPDS.URL, SpaceKey: "primary"}}}
			var out bytes.Buffer
			runMovedPDSCheck(t.Context(), plan, true, &out)
			if strings.TrimSpace(out.String()) != tc.wantLine {
				t.Fatalf("output = %q, want %q", out.String(), tc.wantLine)
			}
			movedAssertPrivate(t, out.String())
		})
	}
}

type movedTestDoer struct {
	client *http.Client
	auth   []string
	closed bool
}

func (d *movedTestDoer) Do(ctx context.Context, request *http.Request, _ string) (*http.Response, error) {
	request = request.WithContext(ctx)
	request.Header.Set("Authorization", "DPoP synthetic-access")
	d.auth = append(d.auth, request.Method+" "+request.URL.Path)
	return d.client.Do(request)
}

func (d *movedTestDoer) Close() { d.closed = true }

func movedRawCID(t *testing.T, data []byte) string {
	t.Helper()
	sum, err := multihash.Sum(data, multihash.SHA2_256, -1)
	if err != nil {
		t.Fatal(err)
	}
	return cidlib.NewCidV1(cidlib.Raw, sum).String()
}

func movedRecordCID(t *testing.T, seed string) string {
	t.Helper()
	sum, err := multihash.Sum([]byte(seed), multihash.SHA2_256, -1)
	if err != nil {
		t.Fatal(err)
	}
	return cidlib.NewCidV1(cidlib.DagCBOR, sum).String()
}

func TestMovedPDSDryRunCountsAndHashesWithoutWriting(t *testing.T) {
	raw := []byte("From: secret-sender@example.test\r\nSubject: SECRET-SUBJECT\r\n\r\nSECRET-BODY")
	blobCID := movedRawCID(t, raw)
	message, _ := json.Marshal(map[string]any{
		"$type": mailbox.MessageCollection, "sha256": mailbox.RawSHA256(raw), "size": len(raw),
		"raw":  map[string]any{"$type": "blob", "ref": map[string]string{"$link": blobCID}, "mimeType": mailbox.MessageMIMEType, "size": len(raw)},
		"note": "SECRET-SUBJECT",
	})
	folder, _ := json.Marshal(map[string]any{"$type": mailbox.FolderRevisionCollection, "name": "SECRET-SUBJECT"})
	var writes int
	pds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes++
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		switch r.URL.Path {
		case "/xrpc/com.atproto.space.listRecords":
			_ = json.NewEncoder(w).Encode(map[string]any{"records": []map[string]any{
				{"collection": mailbox.MessageCollection, "rkey": "3kabc", "cid": movedRecordCID(t, "message"), "value": json.RawMessage(message)},
				{"collection": mailbox.FolderRevisionCollection, "rkey": "3kdef", "cid": movedRecordCID(t, "folder"), "value": json.RawMessage(folder)},
			}})
		case "/xrpc/com.atproto.space.getBlob":
			w.Header().Set("Content-Type", mailbox.MessageMIMEType)
			_, _ = w.Write(raw)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer pds.Close()
	doer := &movedTestDoer{client: pds.Client()}
	plan := movedPDSPlan{Accounts: []movedPDSMember{{DID: movedTestDID, OldOrigin: pds.URL, NewOrigin: "https://new.example", SpaceKey: "primary"}}}
	var out bytes.Buffer
	runMovedPDSDryRun(t.Context(), plan, func(context.Context, movedPDSMember) (officialspaces.ScopedDoer, error) { return doer, nil }, true, &out)
	line := strings.TrimSpace(out.String())
	for _, want := range []string{"account=1 session=alive records=2 ", "blobs=1 blob_bytes=" + fmt.Sprint(len(raw)), "digest=sha256:", "message=1/", "folderRevision=1/"} {
		if !strings.Contains(line, want) {
			t.Fatalf("output %q lacks %q", line, want)
		}
	}
	if writes != 0 || !doer.closed || len(doer.auth) != 2 {
		t.Fatalf("writes=%d closed=%v requests=%v", writes, doer.closed, doer.auth)
	}
	movedAssertPrivate(t, line)

	// The digest depends only on collection, rkey and CID, so a copy can be compared.
	var again bytes.Buffer
	runMovedPDSDryRun(t.Context(), plan, func(context.Context, movedPDSMember) (officialspaces.ScopedDoer, error) {
		return &movedTestDoer{client: pds.Client()}, nil
	}, true, &again)
	if again.String() != out.String() {
		t.Fatalf("digest is not stable: %q vs %q", again.String(), out.String())
	}
}

func TestMovedPDSDryRunReportsDeadAndRefusedSessions(t *testing.T) {
	refused := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"RepoDeactivated","message":"SECRET-BODY ` + movedTestDID + `"}`))
	}))
	defer refused.Close()
	for _, tc := range []struct {
		name    string
		acquire movedPDSReader
		want    string
	}{
		{"dead session", func(context.Context, movedPDSMember) (officialspaces.ScopedDoer, error) {
			return nil, fmt.Errorf("refresh: %w", oauthclient.ErrReauthorizationRequired)
		}, "account=1 session=dead step=session"},
		{"refused session", func(context.Context, movedPDSMember) (officialspaces.ScopedDoer, error) {
			return nil, fmt.Errorf("resume: %w", repository.ErrTarget)
		}, "account=1 session=refused step=session"},
		{"busy session", func(context.Context, movedPDSMember) (officialspaces.ScopedDoer, error) {
			return nil, fmt.Errorf("lock: %w", authvault.ErrAccountBusy)
		}, "account=1 session=busy step=session"},
		{"not moved", func(context.Context, movedPDSMember) (officialspaces.ScopedDoer, error) {
			return nil, movedError("not_moved")
		}, "account=1 session=unchecked state=not_moved"},
		{"refused read", func(context.Context, movedPDSMember) (officialspaces.ScopedDoer, error) {
			return &movedTestDoer{client: refused.Client()}, nil
		}, "account=1 session=alive read=failed step=list_records upstream_status=400 upstream_error=RepoDeactivated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := movedPDSPlan{Accounts: []movedPDSMember{{DID: movedTestDID, OldOrigin: refused.URL, NewOrigin: "https://new.example", SpaceKey: "primary"}}}
			var out bytes.Buffer
			runMovedPDSDryRun(t.Context(), plan, tc.acquire, true, &out)
			if strings.TrimSpace(out.String()) != tc.want {
				t.Fatalf("output = %q, want %q", out.String(), tc.want)
			}
			movedAssertPrivate(t, out.String())
		})
	}
}

func TestMovedPDSPlanIsStrict(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		path := filepath.Join(dir, fmt.Sprintf("plan-%d.json", len(body)))
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good := `{"accounts":[{"did":"` + movedTestDID + `","oldOrigin":"https://old.example","newOrigin":"https://new.example","spaceKey":"primary"}]}`
	if _, err := readMovedPDSPlan(write(good), false); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"accounts":[]}`,
		strings.Replace(good, `"spaceKey"`, `"extra":1,"spaceKey"`, 1),
		strings.Replace(good, "https://new.example", "https://old.example", 1),
		strings.Replace(good, "https://new.example", "http://new.example", 1),
		strings.Replace(good, movedTestDID, "not-a-did", 1),
	} {
		if _, err := readMovedPDSPlan(write(bad), false); err == nil {
			t.Fatalf("accepted bad plan %s", bad)
		}
	}
	for _, bad := range []string{
		strings.Replace(good, "https://new.example", "https://new.example?", 1),
		strings.Replace(good, "https://new.example", "https://new.example#", 1),
		strings.Replace(good, "https://new.example", "https://NEW.example", 1),
		strings.Replace(good, `"spaceKey":"primary"`, `"spaceKey":"primary","spaceKey":"other"`, 1),
		strings.Replace(good, `{"accounts"`, `{"accounts":[],"accounts"`, 1),
		strings.Replace(good, `"spaceKey":"primary"`, `"spaceKey":"primary","NewOrigin":"https://third.example"`, 1),
		strings.Replace(good, `"newOrigin"`, `"NEWORIGIN"`, 1),
		strings.Replace(good, `{"accounts"`, `{"Accounts"`, 1),
	} {
		if _, err := readMovedPDSPlan(write(bad), false); err == nil {
			t.Fatalf("accepted bad plan %s", bad)
		}
	}
	for _, set := range []map[string]string{
		{"moved-pds-check": write(good), "moved-pds-dry-run": write(good + " ")},
		{"moved-pds-dry-run": "", "config": "/etc/broker.json"},
		{"moved-pds-check": "", "certificate-transition": "/etc/plan.json"},
		{"moved-pds-check": ""},
	} {
		if code := movedPDSMain(set); code != 2 {
			t.Fatalf("flags %v exit = %d, want 2", set, code)
		}
	}
	for _, args := range [][]string{
		{"--config", "/abs/config.json", "typo", "--moved-pds-dry-run", "/abs/plan.json"},
		{"--moved-pds-check", "/abs/plan.json", "extra"},
		{"--did:plc:secret-in-flag"},
		{"-h"},
	} {
		if _, ok := parseBrokerFlags(args); ok {
			t.Fatalf("parsed %q", args)
		}
	}
	if set, ok := parseBrokerFlags([]string{"--config", "/abs/config.json"}); !ok || set["config"] != "/abs/config.json" || len(set) != 1 {
		t.Fatalf("ordinary start = %v %v", set, ok)
	}
	withConfig := strings.Replace(good, `{"accounts"`, `{"brokerConfigFile":"/etc/broker.json","accounts"`, 1)
	if code := movedPDSMain(map[string]string{"moved-pds-check": write(withConfig)}); code != 1 {
		t.Fatalf("public check with a vault config exit = %d, want 1", code)
	}
}

func TestMovedPDSStateReadsOnlyAMovedAccount(t *testing.T) {
	member := movedPDSMember{DID: movedTestDID, OldOrigin: "https://old.example", NewOrigin: "https://new.example", SpaceKey: "primary"}
	for current, want := range map[string]error{
		"https://new.example/":  nil,
		"https://old.example":   movedError("not_moved"),
		"https://third.example": movedError("plan_mismatch"),
	} {
		got := movedState(t.Context(), func(context.Context, string) (string, error) { return current, nil }, member)
		if got != want {
			t.Fatalf("%s: got %v, want %v", current, got, want)
		}
	}
	if got := movedState(t.Context(), func(context.Context, string) (string, error) { return "", errors.New("private") }, member); got != movedError("did_unresolved") {
		t.Fatalf("unresolved DID: %v", got)
	}
}

func TestMovedPDSDryRunRefusesTheWrongUserBeforeOpeningTheVault(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	configured := validTestConfig()
	configured.VaultFile, configured.VaultKeyFile = filepath.Join(dir, "vault"), filepath.Join(dir, "key")
	// Garbage the vault: opening it would fail with a different word.
	for _, path := range []string{configured.VaultFile, configured.VaultKeyFile} {
		if err := os.WriteFile(path, []byte("not a vault"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := json.Marshal(configured)
	configPath := filepath.Join(dir, "broker.json")
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COMAIL_INBOX_SHARED_OAUTH", "0")
	owner := movedEUID()
	t.Cleanup(func() { movedEUID = os.Geteuid })
	resolved := false
	resolve := func(context.Context, string) (string, error) { resolved = true; return "", nil }
	for _, euid := range []int{owner + 1, 0} {
		if euid == owner {
			continue
		}
		movedEUID = func() int { return euid }
		if _, _, err := openMovedPDSReader(t.Context(), configPath, resolve); err != movedError("owner_mismatch") {
			t.Fatalf("euid %d: err = %v, want owner_mismatch", euid, err)
		}
	}
	if resolved {
		t.Fatal("wrong user reached the network")
	}
	movedEUID = func() int { return owner }
	// The owner passes; with no broker serving this vault the command stops
	// before it opens the (garbage) vault.
	if _, _, err := openMovedPDSReader(t.Context(), configPath, resolve); err != movedError("broker_not_lock_aware") {
		t.Fatalf("owner err = %v, want broker_not_lock_aware before the vault is opened", err)
	}
	t.Setenv("COMAIL_INBOX_SHARED_OAUTH", "")
	if _, _, err := openMovedPDSReader(t.Context(), configPath, resolve); err != movedError("environment_unset") {
		t.Fatalf("unset environment err = %v", err)
	}
}

func TestMovedPDSDryRunLeavesUninitializedAdmissionsAlone(t *testing.T) {
	const registryRecord = "spaces-admission-registry:v1"
	for _, fixture := range []struct {
		name, record string
	}{
		{name: "absent"},
		{name: "legacy", record: `{"version":1,"admissions":[]}`},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			configured := config{
				BrokerOrigin: "https://broker.example", VaultFile: filepath.Join(dir, "vault"), VaultKeyFile: filepath.Join(dir, "key"),
				InboxLoginEnabled: true, AuthorityEnabled: true,
				Calendar: &calendarConfig{Enabled: true, PerAccount: true},
				Contacts: &contactsConfig{Enabled: true, PerAccount: true},
				Files:    &filesConfig{Enabled: true, PerAccount: true},
			}
			broker, err := authvault.Create(configured.VaultFile, configured.VaultKeyFile)
			if err != nil {
				t.Fatal(err)
			}
			defer broker.Close()
			if fixture.record != "" {
				if err := broker.SetRecord(t.Context(), registryRecord, []byte(fixture.record), time.Time{}); err != nil {
					t.Fatal(err)
				}
			}
			release, err := broker.PrepareAccountLocks()
			if err != nil {
				t.Fatal(err)
			}
			defer release()

			_, closeReader, openErr := newMovedReader(t.Context(), configured, false, nil)
			if closeReader != nil {
				closeReader()
			}
			after, err := broker.GetRecord(t.Context(), registryRecord)
			if fixture.record == "" && !errors.Is(err, authvault.ErrNotFound) {
				t.Errorf("dry run initialized the admission registry: %s (%v)", after, err)
			}
			if fixture.record != "" && (err != nil || string(after) != fixture.record) {
				t.Errorf("dry run changed the admission registry: %s (%v)", after, err)
			}
			if openErr != movedError("vault_unavailable") {
				t.Errorf("dry run before admissions are ready: %v", openErr)
			}
		})
	}
}

func TestMovedPDSAcquireGuardsRefuseBeforeAnySession(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	configured := config{
		BrokerOrigin: "https://broker.example", VaultFile: filepath.Join(dir, "vault"), VaultKeyFile: filepath.Join(dir, "key"),
		InboxLoginEnabled: true, AuthorityEnabled: true,
		Calendar: &calendarConfig{Enabled: true, PerAccount: true},
		Contacts: &contactsConfig{Enabled: true, PerAccount: true},
		Files:    &filesConfig{Enabled: true, PerAccount: true},
	}
	broker, err := authvault.Create(configured.VaultFile, configured.VaultKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	member := movedPDSMember{DID: movedTestDID, OldOrigin: "https://old.example", NewOrigin: "https://new.example", SpaceKey: "primary"}
	steadyPath := "/oauth/client/synthetic/steady.json"
	if _, err := onboardingbroker.OpenAdmissionRegistry(t.Context(), broker, []onboardingbroker.Admission{{
		Account:                  onboardingbroker.Account{DID: member.DID, PDSOrigin: member.OldOrigin, SpaceKey: member.SpaceKey},
		ProvisioningMetadataPath: "/oauth/client/synthetic/provision.json", SteadyMetadataPath: steadyPath,
	}}); err != nil {
		t.Fatal(err)
	}

	movedNameResolver = testIPResolver{}
	t.Cleanup(func() { movedNameResolver = nil })
	// No broker has ever run: the command refuses before reading.
	if _, _, err := newMovedReader(t.Context(), configured, false, nil); err != movedError("broker_not_lock_aware") {
		t.Fatalf("without a broker: err = %v", err)
	}
	// A broker ran once and stopped: the directory exists, but nobody holds
	// the marker, so the command still refuses.
	stopped, err := broker.PrepareAccountLocks()
	if err != nil {
		t.Fatal(err)
	}
	stopped()
	if _, _, err := newMovedReader(t.Context(), configured, false, nil); err != movedError("broker_not_lock_aware") {
		t.Fatalf("after the broker stopped: err = %v", err)
	}
	releaseBroker, err := broker.PrepareAccountLocks()
	if err != nil {
		t.Fatal(err)
	}
	current := member.OldOrigin
	acquire, closeReader, err := newMovedReader(t.Context(), configured, false, func(context.Context, string) (string, error) { return current, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer closeReader()
	clientID, err := inboxClientID(configured.BrokerOrigin + steadyPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		current string
		want    error
	}{
		{member.OldOrigin, movedError("not_moved")},
		{"https://third.example", movedError("plan_mismatch")},
		{member.NewOrigin, movedError("client_key_missing")},
	} {
		current = step.current
		if _, err := acquire(t.Context(), member); err != step.want {
			t.Fatalf("DID document %s: err = %v, want %v", step.current, err, step.want)
		}
	}
	if _, err := broker.GetRecord(t.Context(), inboxClientKeyRecordName(clientID)); !errors.Is(err, authvault.ErrNotFound) {
		t.Fatalf("the dry run created an Inbox client key: %v", err)
	}
	if _, _, err := loadInboxClientKey(t.Context(), broker, clientID); err != nil {
		t.Fatal(err)
	}
	if _, err := acquire(t.Context(), member); err != movedError("no_ready_session") {
		t.Fatalf("with a key but no session: err = %v", err)
	}
	if _, err := acquire(t.Context(), movedPDSMember{DID: member.DID, OldOrigin: "https://other.example", NewOrigin: member.NewOrigin, SpaceKey: "primary"}); err != movedError("admission_mismatch") {
		t.Fatalf("wrong stored origin: err = %v", err)
	}
	// The broker stops: every later account is refused.
	releaseBroker()
	if _, err := acquire(t.Context(), member); err != movedError("broker_not_lock_aware") {
		t.Fatalf("after the broker stopped: err = %v", err)
	}
}

type movedCGNATResolver struct{}

func (movedCGNATResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("100.64.1.1")}}, nil
}

func TestMovedPDSCheckRefusesACarrierNATAddress(t *testing.T) {
	movedNameResolver = movedCGNATResolver{}
	t.Cleanup(func() { movedNameResolver = nil })
	plan := movedPDSPlan{Accounts: []movedPDSMember{{DID: movedTestDID, OldOrigin: "https://old.example", NewOrigin: "https://new.example", SpaceKey: "primary"}}}
	var out bytes.Buffer
	started := time.Now()
	runMovedPDSCheck(t.Context(), plan, false, &out)
	if got := strings.TrimSpace(out.String()); got != "account=1 old_repo=error new_repo=error same_server=unknown new_spaces=unknown" {
		t.Fatalf("output = %q", got)
	}
	// Refused before any dial: an accepted address would wait on the network.
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("check took %s, so it tried to reach the address", elapsed)
	}
}

func TestMovedPDSCommandKeepsTransportLogsQuiet(t *testing.T) {
	var captured bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&captured)
	t.Cleanup(func() { log.SetOutput(previous) })
	movedQuietLogs()
	// A hostile PDS answers, then sends unsolicited bytes on the idle
	// connection; Go's transport would log them through the standard logger.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		// The extra bytes arrive with the response, so they wait on the
		// connection after the client has read the body.
		_, _ = buffered.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}" + movedTestDID + " unsolicited")
		_ = buffered.Flush()
		time.Sleep(200 * time.Millisecond)
	}))
	defer server.Close()
	plan := movedPDSPlan{Accounts: []movedPDSMember{{DID: movedTestDID, OldOrigin: server.URL, NewOrigin: "http://127.0.0.1:1", SpaceKey: "primary"}}}
	var out bytes.Buffer
	runMovedPDSCheck(t.Context(), plan, true, &out)
	time.Sleep(300 * time.Millisecond)
	if strings.Contains(captured.String(), movedTestDID) || strings.Contains(out.String(), movedTestDID) {
		t.Fatalf("the command wrote a DID: log=%q out=%q", captured.String(), out.String())
	}
}

func TestMovedPDSAcquireWaitsForTheAccountLock(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	configured := config{
		BrokerOrigin: "https://broker.example", VaultFile: filepath.Join(dir, "vault"), VaultKeyFile: filepath.Join(dir, "key"),
		InboxLoginEnabled: true, AuthorityEnabled: true,
		Calendar: &calendarConfig{Enabled: true, PerAccount: true},
		Contacts: &contactsConfig{Enabled: true, PerAccount: true},
		Files:    &filesConfig{Enabled: true, PerAccount: true},
	}
	broker, err := authvault.Create(configured.VaultFile, configured.VaultKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	member := movedPDSMember{DID: movedTestDID, OldOrigin: "https://old.example", NewOrigin: "https://new.example", SpaceKey: "primary"}
	if _, err := onboardingbroker.OpenAdmissionRegistry(t.Context(), broker, []onboardingbroker.Admission{{
		Account:                  onboardingbroker.Account{DID: member.DID, PDSOrigin: member.OldOrigin, SpaceKey: member.SpaceKey},
		ProvisioningMetadataPath: "/oauth/client/synthetic/provision.json", SteadyMetadataPath: "/oauth/client/synthetic/steady.json",
	}}); err != nil {
		t.Fatal(err)
	}
	release, err := broker.PrepareAccountLocks()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	acquire, closeReader, err := newMovedReader(t.Context(), configured, false, func(context.Context, string) (string, error) { return member.OldOrigin, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer closeReader()

	// Another process, such as the broker, holds this account.
	holder := exec.Command(os.Args[0], "-test.run=^TestMovedPDSLockHolderProcess$")
	holder.Env = append(os.Environ(), "MOVED_LOCK_HOLDER_VAULT="+configured.VaultFile, "MOVED_LOCK_HOLDER_KEY="+configured.VaultKeyFile)
	stdout, err := holder.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	defer holder.Process.Kill() //nolint:errcheck
	ready := make([]byte, 64)
	if n, _ := stdout.Read(ready); !strings.Contains(string(ready[:n]), "held") {
		t.Fatalf("holder did not take the lock: %q", ready[:n])
	}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if _, err := acquire(ctx, member); !errors.Is(err, authvault.ErrAccountBusy) {
		t.Fatalf("while another process holds the account: err = %v", err)
	}
	_ = holder.Process.Kill()
	_ = holder.Wait()
	if _, err := acquire(t.Context(), member); err != movedError("not_moved") {
		t.Fatalf("after the holder exited: err = %v", err)
	}
}

// TestMovedPDSLockHolderProcess runs only as the child process above.
func TestMovedPDSLockHolderProcess(t *testing.T) {
	vaultPath := os.Getenv("MOVED_LOCK_HOLDER_VAULT")
	if vaultPath == "" {
		return
	}
	store, err := authvault.Open(vaultPath, os.Getenv("MOVED_LOCK_HOLDER_KEY"))
	if err != nil || store.UseAccountLocks() != nil {
		t.Fatal("holder could not open the vault")
	}
	if _, err := store.LockAccount(context.Background(), movedTestDID); err != nil {
		t.Fatal(err)
	}
	os.Stdout.WriteString("held\n")
	time.Sleep(time.Minute)
}

func TestMovedPDSRefusesACopiedVaultWithoutCreatingFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	live, err := authvault.Create(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	release, err := live.PrepareAccountLocks()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	data, err := os.ReadFile(filepath.Join(dir, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "vault-copy"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	configured := config{BrokerOrigin: "https://broker.example", VaultFile: filepath.Join(dir, "vault-copy"), VaultKeyFile: filepath.Join(dir, "key")}
	if _, _, err := newMovedReader(t.Context(), configured, false, nil); err != movedError("broker_not_lock_aware") {
		t.Fatalf("copied vault: err = %v", err)
	}
	after, err := os.ReadDir(dir)
	if err != nil || len(after) != len(before) {
		names := []string{}
		for _, entry := range after {
			names = append(names, entry.Name())
		}
		t.Fatalf("refusing the copy created files: %v", names)
	}
}
