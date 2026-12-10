package officialspaces

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

const atmailTestSpace = "at://" + testSpaceDID + "/space/" + atmail.MailboxSpaceType + "/inbox"

type atmailFixtureRecord struct {
	RKey  string          `json:"rkey"`
	Value json.RawMessage `json:"value"`
}
type atmailFixtureKeys struct {
	authorityOrigin, writerOrigin string
	issuer, kem                   atcrypto.PublicKey
	calls                         []string
}

func (k *atmailFixtureKeys) ResolveCredentialKey(context.Context, syntax.DID, string, bool) (atcrypto.PublicKey, error) {
	return k.issuer, nil
}
func (k *atmailFixtureKeys) ResolveSpaceHost(context.Context, syntax.DID, bool) (string, error) {
	return k.authorityOrigin, nil
}
func (k *atmailFixtureKeys) ResolveRepoSource(_ context.Context, did syntax.DID, fresh bool) (string, atcrypto.PublicKey, error) {
	if fresh {
		k.calls = append(k.calls, did.String())
	}
	if did.String() == "did:example:unavailable" {
		return "", nil, errors.New("synthetic unavailable writer")
	}
	return k.writerOrigin, k.issuer, nil
}
func (k *atmailFixtureKeys) ResolveRepoKEM(context.Context, syntax.DID, bool) (string, atcrypto.PublicKey, error) {
	return k.writerOrigin, k.kem, nil
}

type atmailFixtureReader struct {
	keys             *atmailFixtureKeys
	authority        bool
	acquired, closed int
}

func (r *atmailFixtureReader) AcquireReader(ctx context.Context, target Target) (ScopedDoer, error) {
	if target.SpaceURI != atmailTestSpace || target.Epoch != AtmailMailboxPinnedEpoch {
		return nil, repository.ErrTarget
	}
	config := spacecredential.Config{SpaceURI: target.SpaceURI, SpaceHostOrigin: r.keys.authorityOrigin, SigningKeys: r.keys, AllowHTTP: true, AppAccess: spacecredential.AppAccessOpen}
	var exchange *spacecredential.Exchanger
	var err error
	if r.authority {
		if target.Origin != r.keys.authorityOrigin || target.RepoDID != testSpaceDID {
			return nil, repository.ErrTarget
		}
		exchange, err = spacecredential.NewAtmailAuthority(config)
	} else {
		exchange, err = spacecredential.NewAtmail(spacecredential.AtmailConfig{Config: config, RepoDID: target.RepoDID, RepoOrigin: target.Origin, RepoSigningKeys: r.keys})
	}
	if err != nil {
		return nil, err
	}
	r.acquired++
	credential, err := exchange.Acquire(ctx, fixtureDelegation{})
	if err != nil {
		return nil, err
	}
	return &atmailFixtureCredential{credential, &r.closed}, nil
}

type atmailFixtureCredential struct {
	*spacecredential.Credential
	closed *int
}

func (c *atmailFixtureCredential) Close() { c.Credential.Close(); *c.closed++ }

func atmailTestDelivery(t *testing.T, sender string) json.RawMessage {
	t.Helper()
	value, err := atmail.Delivery(atmail.Message{ID: "e44c7a2c-6395-4556-bbc6-a93ceb6eb35d", Sender: sender, To: []string{testSpaceDID}, Subject: "Synthetic mail", Markdown: "Hello", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	return value
}
func startAtmailMailbox(t *testing.T, records map[string][]atmailFixtureRecord, pages []json.RawMessage, mode string) (*AtmailMailbox, *atmailFixtureKeys, *atmailFixtureReader, *atmailFixtureReader) {
	t.Helper()
	if _, err := os.Stat("../../spacesdk/node_modules/@atproto/space/package.json"); errors.Is(err, os.ErrNotExist) {
		t.Skip("synthetic PDS fixture requires pinned npm packages")
	} else if err != nil {
		t.Fatal(err)
	}
	input := struct {
		Space     string                           `json:"space"`
		Authority string                           `json:"authority"`
		Records   map[string][]atmailFixtureRecord `json:"records"`
		Pages     []json.RawMessage                `json:"pages"`
		Mode      string                           `json:"mode"`
	}{spaceuri.Wire(atmailTestSpace), testSpaceDID, records, pages, mode}
	encoded, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "records.json")
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "node", "../../spacesdk/testdata/atmail-read.mjs", path)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(stdout).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var info struct{ AuthorityOrigin, WriterOrigin, Issuer, KEM string }
	if err := json.Unmarshal(line, &info); err != nil {
		t.Fatal(err)
	}
	issuer, err := atcrypto.ParsePublicDIDKey(info.Issuer)
	if err != nil {
		t.Fatal(err)
	}
	kem, err := atcrypto.ParsePublicDIDKey(info.KEM)
	if err != nil {
		t.Fatal(err)
	}
	keys := &atmailFixtureKeys{authorityOrigin: info.AuthorityOrigin, writerOrigin: info.WriterOrigin, issuer: issuer, kem: kem}
	authority, reader := &atmailFixtureReader{keys: keys, authority: true}, &atmailFixtureReader{keys: keys}
	mailbox, err := NewAtmailMailbox(AtmailMailboxConfig{Origin: info.AuthorityOrigin, SpaceURI: atmailTestSpace, Epoch: AtmailMailboxPinnedEpoch, AllowHTTP: true, RepoSigningKeys: keys}, authority, reader)
	if err != nil {
		t.Fatal(err)
	}
	return mailbox, keys, authority, reader
}
func atmailTestPages(t *testing.T, dids ...string) []json.RawMessage {
	t.Helper()
	entries := make([]map[string]any, len(dids))
	for i, did := range dids {
		entries[i] = inventoryEntry(did, uint64(i+1), uint64(i+1))
	}
	var pages []json.RawMessage
	for len(entries) > 0 {
		n := min(100, len(entries))
		pages = append(pages, json.RawMessage(inventoryPage(t, entries[:n]...)))
		entries = entries[n:]
	}
	return append(pages, json.RawMessage(inventoryPage(t)))
}

func TestAtmailMailboxReadsOtherPDSAndSkipsInvalidDeliveries(t *testing.T) {
	valid := atmailTestDelivery(t, testDID)
	unsupported := json.RawMessage(strings.Replace(string(valid), `"version":1`, `"version":2`, 1))
	records := map[string][]atmailFixtureRecord{testDID: {{"valid", valid}, {"forged", atmailTestDelivery(t, testSpaceDID)}, {"future", unsupported}, {"malformed", json.RawMessage(`{"$type":"network.atmail.delivery"}`)}}}
	mailbox, keys, authority, reader := startAtmailMailbox(t, records, atmailTestPages(t, testDID, "did:example:unavailable"), "")
	got, err := mailbox.ReadDeliveries(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Deliveries) != 1 || got.Invalid != 2 || got.Unsupported != 1 || len(got.UnavailableWriters) != 1 || got.UnavailableWriters[0] != "did:example:unavailable" {
		t.Fatalf("deliveries=%d invalid=%d unsupported=%d unavailable=%d", len(got.Deliveries), got.Invalid, got.Unsupported, len(got.UnavailableWriters))
	}
	delivery := got.Deliveries[0]
	if delivery.URI != atmailTestSpace+"/"+testDID+"/"+atmail.DeliveryCollection+"/valid" || !validRecordCID(delivery.CID) || delivery.Delivery.Message.Sender != testDID || delivery.Delivery.Message.Markdown != "Hello" {
		t.Fatal("wrong validated delivery or provenance")
	}
	if keys.authorityOrigin == keys.writerOrigin || len(keys.calls) < 2 || authority.acquired != 1 || authority.closed != 1 || reader.acquired != 1 || reader.closed != 1 {
		t.Fatal("read did not separate PDS targets, refresh identity, or close credentials")
	}
}
func TestAtmailMailboxWriterBoundFailsClosed(t *testing.T) {
	dids := make([]string, 101)
	for i := range dids {
		dids[i] = fmt.Sprintf("did:example:writer%d", i)
	}
	mailbox, keys, _, reader := startAtmailMailbox(t, map[string][]atmailFixtureRecord{}, atmailTestPages(t, dids...), "")
	got, err := mailbox.ReadDeliveries(t.Context())
	if !errors.Is(err, ErrAtmailReadLimit) || len(got.Deliveries) != 0 || len(keys.calls) != 0 || reader.acquired != 0 {
		t.Fatalf("writer bound did not fail before writer reads: %v", err)
	}
}
func TestAtmailMailboxRecordBoundsFailClosed(t *testing.T) {
	for _, mode := range []string{"count", "aggregate count", "bytes"} {
		t.Run(mode, func(t *testing.T) {
			valid := atmailTestDelivery(t, testDID)
			records := map[string][]atmailFixtureRecord{}
			switch mode {
			case "count":
				for i := 0; i < 1001; i++ {
					records[testDID] = append(records[testDID], atmailFixtureRecord{fmt.Sprintf("record-%04d", i), valid})
				}
			case "aggregate count":
				for _, did := range []string{testDID, testSpaceDID} {
					for i := 0; i < 501; i++ {
						records[did] = append(records[did], atmailFixtureRecord{fmt.Sprintf("record-%04d", i), atmailTestDelivery(t, did)})
					}
				}
			case "bytes":
				records[testDID] = []atmailFixtureRecord{{"oversized", json.RawMessage(`{"$type":"network.atmail.delivery","padding":"` + strings.Repeat("x", int(atmail.Ceilings().DeliveryBytes)) + `"}`)}}
			}
			dids := []string{testDID}
			if mode == "aggregate count" {
				dids = append(dids, testSpaceDID)
			}
			mailbox, _, _, _ := startAtmailMailbox(t, records, atmailTestPages(t, dids...), "")
			got, err := mailbox.ReadDeliveries(t.Context())
			if !errors.Is(err, ErrAtmailReadLimit) || len(got.Deliveries) != 0 {
				t.Fatalf("record bound did not fail closed: %v", err)
			}
		})
	}
}
func TestAtmailMailboxDoesNotReturnUnverifiedOrUnavailableWriter(t *testing.T) {
	for _, mode := range []string{"bad-mac", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			mailbox, _, _, reader := startAtmailMailbox(t, map[string][]atmailFixtureRecord{testDID: {{"valid", atmailTestDelivery(t, testDID)}}}, atmailTestPages(t, testDID), mode)
			got, err := mailbox.ReadDeliveries(t.Context())
			if err != nil || len(got.Deliveries) != 0 || len(got.UnavailableWriters) != 1 || reader.acquired != reader.closed {
				t.Fatalf("failed writer read returned mail: %v", err)
			}
		})
	}
}
