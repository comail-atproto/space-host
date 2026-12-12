package officialspaces

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
)

type habitatTestSource struct {
	t                *testing.T
	handle           func(*http.Request, string) (*http.Response, error)
	acquired, closed int
	readerDID        string
}

func (s *habitatTestSource) SnapshotReaderDID() string { return s.readerDID }

func (s *habitatTestSource) acquire(target Target) (ScopedDoer, error) {
	if target != (Target{Origin: "https://spaces.example", SpaceURI: testSpaceURI, RepoDID: testDID, Epoch: HabitatPinnedEpoch}) {
		return nil, repository.ErrTarget
	}
	s.acquired++
	return &scriptedDoer{handle: func(r *http.Request, e string) (*http.Response, error) {
		if !strings.HasPrefix(e, "network.habitat.") || r.URL.Path != "/xrpc/"+e {
			s.t.Fatalf("wrong authenticated endpoint: %s %s", r.URL, e)
		}
		return s.handle(r, e)
	}, closed: func() { s.closed++ }}, nil
}
func (s *habitatTestSource) AcquireWriter(_ context.Context, target Target) (ScopedDoer, error) {
	return s.acquire(target)
}
func (s *habitatTestSource) AcquireReader(_ context.Context, target Target) (ScopedDoer, error) {
	return s.acquire(target)
}
func habitatTestConfig() Config {
	return Config{Origin: "https://spaces.example", SpaceAuthorityDID: testSpaceDID, RepoDID: testDID, SpaceKey: "primary", Epoch: HabitatPinnedEpoch, ApplicationRecordValidator: acceptTestApplicationRecord}
}
func newHabitatTestClient(t *testing.T, source *habitatTestSource) *Client {
	t.Helper()
	client, err := NewHabitat(habitatTestConfig(), source, source)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestHabitatConstructorKeepsProfilesSeparate(t *testing.T) {
	source := &habitatTestSource{t: t}
	config := habitatTestConfig()
	if _, err := New(config, source, source); !errors.Is(err, repository.ErrUnsupported) {
		t.Fatalf("official constructor accepted Habitat: %v", err)
	}
	client := newHabitatTestClient(t, source)
	if client.TransportID() != "habitat-spaces-transport@"+HabitatPinnedEpoch {
		t.Fatal(client.TransportID())
	}
	for _, epoch := range []string{PinnedEpoch, "", HabitatPinnedEpoch + "-unknown"} {
		config.Epoch = epoch
		if _, err := NewHabitat(config, source, source); !errors.Is(err, repository.ErrUnsupported) {
			t.Fatalf("accepted epoch %q: %v", epoch, err)
		}
	}
	config = habitatTestConfig()
	config.SpaceKey = "*"
	if _, err := NewHabitat(config, source, source); err == nil {
		t.Fatal("wildcard accepted")
	}
	config = habitatTestConfig()
	config.Origin = "http://spaces.example"
	if _, err := NewHabitat(config, source, source); err == nil {
		t.Fatal("insecure origin accepted")
	}
}

func TestHabitatCreatesUseAtomicWireFormatAndBound(t *testing.T) {
	source := &habitatTestSource{t: t}
	source.handle = func(r *http.Request, e string) (*http.Response, error) {
		if e != "network.habitat.space.applyWrites" {
			t.Fatal(e)
		}
		var input struct {
			Space, Repo string
			Validate    bool
			Writes      []struct {
				Type                     string `json:"$type"`
				Action, Collection, RKey string
				Value                    json.RawMessage
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			t.Fatal(err)
		}
		if input.Space != testSpaceURI || input.Repo != testDID || input.Validate || len(input.Writes) != 100 {
			t.Fatalf("bad write target or batch")
		}
		results := make([]map[string]string, len(input.Writes))
		for i, w := range input.Writes {
			if w.Action != "create" || w.Type != "network.habitat.space.applyWrites#create" {
				t.Fatalf("invalid create discriminator")
			}
			results[i] = map[string]string{"$type": "network.habitat.space.applyWrites#result", "uri": testSpaceURI + "/" + testDID + "/" + w.Collection + "/" + w.RKey, "cid": testCID}
		}
		data, _ := json.Marshal(map[string]any{"results": results})
		return jsonResponse(r, 200, string(data)), nil
	}
	client := newHabitatTestClient(t, source)
	creates := make([]Create, 101)
	for i := range creates {
		creates[i] = Create{Collection: mailbox.MessageCollection, RKey: fmt.Sprintf("message-%d", i), Value: json.RawMessage(`{"$type":"email.atmos.message"}`)}
	}
	if _, err := client.CreateBatch(context.Background(), creates); !errors.Is(err, mailbox.ErrInvalidRecord) || source.acquired != 0 {
		t.Fatalf("oversize batch was sent: %v", err)
	}
	if _, err := client.CreateBatch(context.Background(), creates[:100]); err != nil {
		t.Fatal(err)
	}
	if source.acquired != 1 || source.closed != 1 {
		t.Fatal("writer not released")
	}
}

func TestHabitatUploadValidatesOptionalCIDWithoutRelaxingOfficialDecoder(t *testing.T) {
	raw := []byte("Subject: synthetic\r\n\r\nfixture\r\n")
	blobCID := testBlobCID(t, raw)
	for _, receipt := range []string{"", blobCID, testCID} {
		t.Run(receipt, func(t *testing.T) {
			response := fmt.Sprintf(`{"blob":{"$type":"blob","ref":{"$link":%q},"mimeType":"message/rfc822","size":%d},"cid":%q}`, blobCID, len(raw), receipt)
			source := &habitatTestSource{t: t, handle: func(r *http.Request, e string) (*http.Response, error) {
				if e != "network.habitat.repo.uploadBlob" {
					t.Fatal(e)
				}
				return jsonResponse(r, 200, response), nil
			}}
			_, err := newHabitatTestClient(t, source).UploadMessageBlob(context.Background(), raw)
			if (err != nil) != (receipt == testCID) {
				t.Fatalf("receipt %q: %v", receipt, err)
			}
			official := newTestClient(t, &scriptedDoer{handle: func(r *http.Request, _ string) (*http.Response, error) { return jsonResponse(r, 200, response), nil }}, &scriptedSource{})
			if _, err := official.UploadMessageBlob(context.Background(), raw); err == nil {
				t.Fatal("official accepted Habitat-only receipt field")
			}
		})
	}
}

func TestHabitatReadsFixtureProducedByPinnedHabitatSource(t *testing.T) {
	car, err := os.ReadFile("testdata/habitat/repo.car")
	if err != nil {
		t.Fatal(err)
	}
	latest, err := os.ReadFile("testdata/habitat/latest.json")
	if err != nil {
		t.Fatal(err)
	}
	latestAfter, err := os.ReadFile("testdata/habitat/latest-after.json")
	if err != nil {
		t.Fatal(err)
	}
	key, err := atcrypto.ParsePrivateBytesP256(bytes.Repeat([]byte{0x11}, 32))
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"valid", "host signed", "official type", "wrong source", "corrupt car", "moving head"} {
		t.Run(scenario, func(t *testing.T) {
			source := &habitatTestSource{t: t, readerDID: "did:example:habitat-cache-" + strings.ReplaceAll(scenario, " ", "-")}
			calls := 0
			source.handle = func(r *http.Request, e string) (*http.Response, error) {
				calls++
				if r.URL.Query().Get("space") != testSpaceURI || r.URL.Query().Get("repo") != testDID {
					t.Fatal("unbound read")
				}
				switch e {
				case "network.habitat.space.getLatestCommit":
					value := string(latest)
					if scenario == "host signed" {
						value = strings.Replace(value, `"commit":{`, `"commit":{"habitatSigned":true,`, 1)
					}
					if scenario == "official type" {
						value = strings.ReplaceAll(value, "network.habitat.space.defs", "com.atproto.space.defs")
					}
					if scenario == "moving head" && calls == 3 || scenario == "valid" && calls > 3 {
						value = string(latestAfter)
					}
					return jsonResponse(r, 200, value), nil
				case "network.habitat.space.getRepo":
					if len(r.URL.Query()) != 2 {
						return jsonResponse(r, 400, `{"error":"InvalidRequest"}`), nil
					}
					data := car
					if scenario == "corrupt car" {
						data = tamperLastByte(data)
					}
					return rawBytesResponse(r, 200, "application/vnd.ipld.car", data), nil
				default:
					t.Fatal(e)
					return nil, nil
				}
			}
			client := newHabitatTestClient(t, source)
			defer sourceSnapshots.invalidate(snapshotCacheKey{target: client.target, readerDID: source.readerDID})
			resolver := staticRepoKeyResolver{key: public}
			client.repoKeys = resolver
			if scenario == "wrong source" {
				client.repoKeys = wrongHostRepoKeyResolver{resolver}
			}
			snapshot, err := client.ReadSourceAuthenticatedRepository(context.Background())
			if scenario != "valid" {
				if !errors.Is(err, ErrSnapshotVerification) && !(scenario == "wrong source" && errors.Is(err, repository.ErrTarget)) {
					t.Fatalf("accepted invalid source: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !snapshot.valid() || snapshot.Target().Epoch != HabitatPinnedEpoch || len(snapshot.records) != 3 || calls != 3 || source.closed != 1 {
				t.Fatal("incomplete stable snapshot")
			}
			// The fixture serves the newer commit with the old CAR. The
			// compatibility path must request a full export and reject it.
			if _, err := client.ReadSourceAuthenticatedRepository(t.Context()); !errors.Is(err, ErrSourceChanged) || calls != 5 {
				t.Fatalf("changed Habitat head: requests=%d error=%v", calls, err)
			}
			// The official profile cannot interpret Habitat CARs or commit MACs.
			officialTarget := client.Target()
			officialTarget.Epoch = PinnedEpoch
			if _, err := verifyFullSourceCAR(context.Background(), bytes.NewReader(car), officialTarget, resolver); !errors.Is(err, ErrSnapshotVerification) {
				t.Fatalf("official accepted Habitat CAR: %v", err)
			}
		})
	}
}

func TestHabitatStreamRepoUsesFullExportAndRejectsExcludedValues(t *testing.T) {
	source := &habitatTestSource{t: t, handle: func(r *http.Request, endpoint string) (*http.Response, error) {
		if endpoint != "network.habitat.space.getRepo" || len(r.URL.Query()) != 2 || r.URL.Query().Get("space") != testSpaceURI || r.URL.Query().Get("repo") != testDID {
			t.Fatalf("unsupported Habitat export request: %s", r.URL)
		}
		return rawBytesResponse(r, 200, "application/vnd.ipld.car", []byte("raw export fixture")), nil
	}}
	client := newHabitatTestClient(t, source)
	var received []byte
	consume := func(r io.Reader) error { var err error; received, err = io.ReadAll(r); return err }
	if err := client.StreamRepo(t.Context(), true, consume); !errors.Is(err, repository.ErrUnsupported) || source.acquired != 0 {
		t.Fatalf("unsupported partial export borrowed a credential: %v, leases %d", err, source.acquired)
	}
	if err := client.StreamRepo(t.Context(), false, consume); err != nil || string(received) != "raw export fixture" || source.closed != 1 {
		t.Fatalf("full export failed: %v", err)
	}
}

func TestHabitatBlobReadUsesSpaceAndCIDAndVerifiesContent(t *testing.T) {
	raw := []byte("synthetic Habitat message")
	cid := testBlobCID(t, raw)
	for _, corrupt := range []bool{false, true} {
		source := &habitatTestSource{t: t, handle: func(r *http.Request, endpoint string) (*http.Response, error) {
			q := r.URL.Query()
			if endpoint != "network.habitat.space.getBlob" || len(q) != 2 || q.Get("space") != testSpaceURI || q.Get("cid") != cid {
				t.Fatalf("unsupported Habitat blob request: %s", r.URL)
			}
			body := raw
			if corrupt {
				body = []byte("substituted")
			}
			return rawBytesResponse(r, 200, mailbox.MessageMIMEType, body), nil
		}}
		got, err := newHabitatTestClient(t, source).GetBlob(t.Context(), cid)
		if corrupt {
			if !errors.Is(err, mailbox.ErrIntegrity) || len(got) != 0 {
				t.Fatalf("accepted changed bytes: %v", err)
			}
		} else if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("valid blob read failed: %v", err)
		}
		if source.acquired != 1 || source.closed != 1 {
			t.Fatal("blob credential escaped its lease")
		}
	}
}

// Keep the fixture's endpoint source honest: failures must not leak response bodies.
func TestHabitatProviderErrorsRemainRedacted(t *testing.T) {
	source := &habitatTestSource{t: t, handle: func(r *http.Request, _ string) (*http.Response, error) {
		return &http.Response{Request: r, StatusCode: 401, Body: io.NopCloser(strings.NewReader(`{"error":"Unauthorized","message":"private-token"}`))}, nil
	}}
	_, err := newHabitatTestClient(t, source).InspectRecord(context.Background(), mailbox.MessageCollection, "one")
	if err == nil || strings.Contains(err.Error(), "private-token") || source.closed != 1 {
		t.Fatalf("unsafe failure: %v", err)
	}
}

func TestHabitatCommitRequiresMemberMarkerAndItsOwnMAC(t *testing.T) {
	car, err := os.ReadFile("testdata/habitat/repo.car")
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(bytes.NewReader(car))
	if _, err := readCARSection(reader, maxCARHeaderBytes); err != nil {
		t.Fatal(err)
	}
	_, block, err := readCARBlock(reader, maxCommitBlockBytes)
	if err != nil {
		t.Fatal(err)
	}
	commit, err := parseSignedCommitForEpoch(block, HabitatPinnedEpoch)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []byte{0xf5, 0xf6, 0x00} {
		changed := bytes.Replace(block, append([]byte("habitatSigned"), 0xf4), append([]byte("habitatSigned"), marker), 1)
		if bytes.Equal(changed, block) {
			t.Fatal("fixture missing signer marker")
		}
		if _, err := parseSignedCommitForEpoch(changed, HabitatPinnedEpoch); !errors.Is(err, ErrSnapshotVerification) {
			t.Fatalf("accepted signer marker %x: %v", marker, err)
		}
	}
	if _, err := parseSignedCommitForEpoch(encodeCommitNode(t, commit), HabitatPinnedEpoch); !errors.Is(err, ErrSnapshotVerification) {
		t.Fatal("accepted missing Habitat signer marker")
	}
	key, err := atcrypto.ParsePrivateBytesP256(bytes.Repeat([]byte{0x11}, 32))
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	target := Target{Origin: "https://spaces.example", SpaceURI: testSpaceURI, RepoDID: testDID, Epoch: HabitatPinnedEpoch}
	resolver := staticRepoKeyResolver{key: public}
	if err := verifyCommitConsistency(context.Background(), commit, target, resolver); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"official mac", "bad signature", "other repo", "other space", "official epoch", "unknown epoch"} {
		t.Run(scenario, func(t *testing.T) {
			changed := cloneSignedCommit(commit)
			wrong := target
			switch scenario {
			case "official mac":
				changed.MAC = computeCommitMAC(changed.IKM, commitContext(target.SpaceURI, target.RepoDID, changed.Revision, changed.IKM), changed.Hash)
			case "bad signature":
				changed.Signature[0] ^= 1
			case "other repo":
				wrong.RepoDID = testSpaceDID
			case "other space":
				wrong.SpaceURI += "-other"
			case "official epoch":
				wrong.Epoch = PinnedEpoch
			case "unknown epoch":
				wrong.Epoch += "-unknown"
			}
			if err := verifyCommitConsistency(context.Background(), changed, wrong, resolver); !errors.Is(err, ErrSnapshotVerification) {
				t.Fatalf("accepted changed commit: %v", err)
			}
		})
	}
}
