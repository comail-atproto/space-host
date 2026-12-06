package mailboxstate

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/ipfs/go-cid"
	"github.com/ipld/go-ipld-prime/codec"
	"github.com/ipld/go-ipld-prime/codec/dagcbor"
	"github.com/ipld/go-ipld-prime/datamodel"
	"github.com/ipld/go-ipld-prime/fluent"
	cidlink "github.com/ipld/go-ipld-prime/linking/cid"
	"github.com/ipld/go-ipld-prime/node/basicnode"
	"lukechampine.com/blake3"
)

func TestReduceOfficialSpacesSourceAcceptsOnlyAuthenticatedSourceCapability(t *testing.T) {
	inventory := validOfficialInventory(t)
	source := readSyntheticAuthenticatedSource(t, inventory)

	reduced, err := ReduceOfficialSpacesSource(context.Background(), source)
	if err != nil {
		t.Fatal(err)
	}
	if reduced.Target() != inventory.target || reduced.Revision() != inventory.revision ||
		len(reduced.Messages()) != 1 || len(reduced.MessageStates()) != 1 ||
		len(reduced.Folders()) != len(standardFolderRoles) {
		t.Fatalf("unexpected public reduction: target=%+v revision=%q messages=%d states=%d folders=%d",
			reduced.Target(), reduced.Revision(), len(reduced.Messages()), len(reduced.MessageStates()), len(reduced.Folders()))
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ReduceOfficialSpacesSource(ctx, source); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled public reduction error=%v", err)
	}
	if _, err := ReduceOfficialSpacesSource(context.Background(), &officialspaces.SourceAuthenticatedRepository{}); !errors.Is(err, ErrSourceReduction) {
		t.Fatalf("zero source error=%v", err)
	}
}

func TestReduceOfficialSpacesSourceRedactsSemanticRecordFailure(t *testing.T) {
	inventory := validOfficialInventory(t)
	secretRKey := ""
	for index, record := range inventory.records {
		if record.Collection != "email.atmos.message" {
			continue
		}
		message := sourceMessageRecord(t, inventory.target.RepoDID, "", "message")
		message.InitialMailbox = strings.Repeat("x", 256)
		inventory.records[index] = sourceRecord(t, record.Collection, record.RKey, message)
		secretRKey = record.RKey
	}
	if secretRKey == "" {
		t.Fatal("synthetic inventory has no message record")
	}
	source := readSyntheticAuthenticatedSource(t, inventory)
	_, err := ReduceOfficialSpacesSource(context.Background(), source)
	if !errors.Is(err, ErrSourceReduction) || err.Error() != ErrSourceReduction.Error() || strings.Contains(err.Error(), secretRKey) {
		t.Fatalf("public reduction leaked semantic failure: %v", err)
	}
}

func TestReduceOfficialSpacesSourceRejectsCaseFoldedDAGCBORFields(t *testing.T) {
	inventory := validOfficialInventory(t)
	mutated := false
	for index, record := range inventory.records {
		if record.Collection != mailbox.MessageCollection {
			continue
		}
		encodedJSON, _, err := officialRecordJSON(record.Value)
		if err != nil {
			t.Fatal(err)
		}
		var value map[string]any
		if err := json.Unmarshal(encodedJSON, &value); err != nil {
			t.Fatal(err)
		}
		value["SHA256"] = value["sha256"]
		delete(value, "sha256")
		inventory.records[index] = sourceRecord(t, record.Collection, record.RKey, value)
		mutated = true
		break
	}
	if !mutated {
		t.Fatal("synthetic inventory has no message record")
	}
	source := readSyntheticAuthenticatedSource(t, inventory)
	if _, err := ReduceOfficialSpacesSource(context.Background(), source); !errors.Is(err, ErrSourceReduction) {
		t.Fatalf("case-folded DAG-CBOR field error=%v; want redacted source failure", err)
	}
}

func readSyntheticAuthenticatedSource(t *testing.T, inventory officialSpacesInventory) *officialspaces.SourceAuthenticatedRepository {
	t.Helper()
	client, credentials := newSyntheticAuthenticatedClient(t, inventory, nil)
	source, err := client.ReadSourceAuthenticatedRepository(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if credentials.acquired != 1 || credentials.closed != 1 {
		t.Fatalf("credential acquired=%d closed=%d", credentials.acquired, credentials.closed)
	}
	return source
}

func newSyntheticAuthenticatedClient(
	t *testing.T,
	inventory officialSpacesInventory,
	blobs map[string][]byte,
	readerDID ...string,
) (*officialspaces.Client, *syntheticSourceCredentials) {
	t.Helper()
	privateKey, err := atcrypto.ParsePrivateBytesP256(bytes.Repeat([]byte{0x71}, 32))
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := privateKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}

	resolver := syntheticSourceKeys{target: inventory.target, key: publicKey}

	latest, car := encodeSyntheticSource(t, inventory, privateKey)
	credentials := &syntheticSourceCredentials{t: t, target: inventory.target, latest: latest, car: car, blobs: blobs}
	if len(readerDID) != 0 {
		credentials.readerDID = readerDID[0]
	}
	constructor := officialspaces.New
	if inventory.target.Epoch == officialspaces.HabitatPinnedEpoch {
		constructor = officialspaces.NewHabitat
	}
	client, err := constructor(officialspaces.Config{
		Origin: inventory.target.Origin, SpaceAuthorityDID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
		RepoDID: inventory.target.RepoDID, SpaceKey: "primary", Epoch: inventory.target.Epoch,
		RepoSigningKeys: resolver, ApplicationRecordValidator: ValidateOfficialCreate,
	}, credentials, credentials)
	if err != nil {
		t.Fatal(err)
	}
	return client, credentials
}

type syntheticSourceKeys struct {
	target officialspaces.Target
	key    atcrypto.PublicKey
}

func (keys syntheticSourceKeys) ResolveRepoSource(ctx context.Context, did syntax.DID, _ bool) (string, atcrypto.PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	if did.String() != keys.target.RepoDID {
		return "", nil, errors.New("synthetic source target mismatch")
	}
	return keys.target.Origin, keys.key, nil
}

type syntheticSourceCredentials struct {
	mu        sync.Mutex
	readerDID string
	t         *testing.T
	target    officialspaces.Target
	latest    string
	after     string
	car       []byte
	blobs     map[string][]byte
	acquired  int
	closed    int
	blobGets  int
	repoGets  int
	headGets  int
	doErr     error
	// blobType replaces the getBlob Content-Type when set.
	blobType string
}

func (source *syntheticSourceCredentials) SnapshotReaderDID() string { return source.readerDID }

func (source *syntheticSourceCredentials) AcquireReader(_ context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	source.mu.Lock()
	defer source.mu.Unlock()
	if target != source.target {
		return nil, errors.New("synthetic source target mismatch")
	}
	source.acquired++
	return &syntheticSourceDoer{source: source}, nil
}

func (source *syntheticSourceCredentials) AcquireWriter(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error) {
	return nil, errors.New("synthetic writer must remain unused")
}

type syntheticSourceDoer struct {
	source   *syntheticSourceCredentials
	calls    int
	blobRead bool
}

func (doer *syntheticSourceDoer) Do(_ context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	doer.source.mu.Lock()
	defer doer.source.mu.Unlock()
	if doer.source.doErr != nil {
		return nil, doer.source.doErr
	}
	if doer.source.target.Epoch == officialspaces.HabitatPinnedEpoch {
		if !strings.HasPrefix(endpoint, "network.habitat.") || request.URL.Path != "/xrpc/"+endpoint {
			doer.source.t.Fatal("wrong Habitat endpoint")
		}
		endpoint = strings.Replace(endpoint, "network.habitat.", "com.atproto.", 1)
	}
	doer.calls++
	var contentType string
	var body []byte
	switch endpoint {
	case "com.atproto.space.getLatestCommit":
		doer.source.headGets++
		latest := doer.source.latest
		if doer.blobRead && doer.source.after != "" {
			latest = doer.source.after
		}
		contentType, body = "application/json", []byte(latest)
	case "com.atproto.space.getRepo":
		if request.URL.Query().Get("excludeValues") != "" {
			doer.source.t.Fatalf("repo endpoint=%q URL=%s", endpoint, request.URL)
		}
		doer.source.repoGets++
		contentType, body = "application/vnd.ipld.car", doer.source.car
	case "com.atproto.space.getBlob":
		data, ok := doer.source.blobs[request.URL.Query().Get("cid")]
		if !ok {
			doer.source.t.Fatal("unexpected blob CID")
		}
		doer.blobRead = true
		doer.source.blobGets++
		contentType, body = mailbox.MessageMIMEType, data
		if doer.source.blobType != "" {
			contentType = doer.source.blobType
		}
	default:
		doer.source.t.Fatalf("unexpected source call %d", doer.calls)
	}
	return &http.Response{
		StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {contentType}},
		Body: io.NopCloser(bytes.NewReader(body)), Request: request,
	}, nil
}

func (doer *syntheticSourceDoer) Close() {
	doer.source.mu.Lock()
	defer doer.source.mu.Unlock()
	doer.source.closed++
}

type syntheticCommit struct {
	hash, ikm, signature, mac []byte
	revision                  string
}

func encodeSyntheticSource(t *testing.T, inventory officialSpacesInventory, privateKey atcrypto.PrivateKey) (string, []byte) {
	t.Helper()
	records := append([]officialspaces.SourceRecord(nil), inventory.records...)
	sort.Slice(records, func(left, right int) bool {
		leftPath := records[left].Collection + "/" + records[left].RKey
		rightPath := records[right].Collection + "/" + records[right].RKey
		if len(leftPath) != len(rightPath) {
			return len(leftPath) < len(rightPath)
		}
		return leftPath < rightPath
	})
	indexNode := fluent.MustBuildMap(basicnode.Prototype.Any, int64(len(records)), func(index fluent.MapAssembler) {
		for _, record := range records {
			recordCID, err := cid.Parse(record.CID)
			if err != nil {
				t.Fatal(err)
			}
			index.AssembleEntry(record.Collection + "/" + record.RKey).AssignLink(cidlink.Link{Cid: recordCID})
		}
	})
	indexBytes := encodeSyntheticNode(t, indexNode)
	indexCID := sourceDAGCBORCID(t, indexBytes)

	hash := syntheticLtHash(records)
	ikm := bytes.Repeat([]byte{0x72}, sha256.Size)
	commitContext := []byte("atproto-space-v1")
	for _, field := range [][]byte{[]byte(inventory.target.SpaceURI), []byte(inventory.target.RepoDID), []byte(inventory.revision), ikm} {
		commitContext = binary.BigEndian.AppendUint16(commitContext, uint16(len(field)))
		commitContext = append(commitContext, field...)
	}
	signature, err := privateKey.HashAndSign(commitContext)
	if err != nil {
		t.Fatal(err)
	}
	prk := ikm
	if inventory.target.Epoch == officialspaces.HabitatPinnedEpoch {
		extract := hmac.New(sha256.New, make([]byte, sha256.Size))
		_, _ = extract.Write(ikm)
		prk = extract.Sum(nil)
	}
	expander := hmac.New(sha256.New, prk)
	_, _ = expander.Write(commitContext)
	_, _ = expander.Write([]byte{1})
	macKey := expander.Sum(nil)
	macHash := hmac.New(sha256.New, macKey)
	_, _ = macHash.Write(hash[:])
	commit := syntheticCommit{hash: hash[:], ikm: ikm, signature: signature, mac: macHash.Sum(nil), revision: inventory.revision}
	commitBytes := encodeSyntheticNode(t, fluent.MustBuildMap(basicnode.Prototype.Any, 6, func(value fluent.MapAssembler) {
		if inventory.target.Epoch == officialspaces.HabitatPinnedEpoch {
			value.AssembleEntry("habitatSigned").AssignBool(false)
		}
		value.AssembleEntry("ver").AssignInt(1)
		value.AssembleEntry("hash").AssignBytes(commit.hash)
		value.AssembleEntry("ikm").AssignBytes(commit.ikm)
		value.AssembleEntry("sig").AssignBytes(commit.signature)
		value.AssembleEntry("mac").AssignBytes(commit.mac)
		value.AssembleEntry("rev").AssignString(commit.revision)
	}))
	commitCID := sourceDAGCBORCID(t, commitBytes)
	header := encodeSyntheticNode(t, fluent.MustBuildMap(basicnode.Prototype.Any, 2, func(value fluent.MapAssembler) {
		value.AssembleEntry("roots").CreateList(2, func(roots fluent.ListAssembler) {
			roots.AssembleValue().AssignLink(cidlink.Link{Cid: commitCID})
			roots.AssembleValue().AssignLink(cidlink.Link{Cid: indexCID})
		})
		value.AssembleEntry("version").AssignInt(1)
	}))
	car := appendSyntheticCARSection(nil, header)
	car = appendSyntheticCARBlock(car, commitCID, commitBytes)
	car = appendSyntheticCARBlock(car, indexCID, indexBytes)
	if inventory.target.Epoch == officialspaces.HabitatPinnedEpoch {
		sort.Slice(records, func(i, j int) bool {
			return records[i].Collection+"/"+records[i].RKey < records[j].Collection+"/"+records[j].RKey
		})
	}
	for _, record := range records {
		recordCID, err := cid.Parse(record.CID)
		if err != nil {
			t.Fatal(err)
		}
		car = appendSyntheticCARBlock(car, recordCID, record.Value)
	}
	latestBytes, err := json.Marshal(map[string]any{"commit": map[string]any{
		"$type": "com.atproto.space.defs#signedCommit",
		"ver":   1, "hash": syntheticLexBytes(commit.hash), "ikm": syntheticLexBytes(commit.ikm),
		"sig": syntheticLexBytes(commit.signature), "mac": syntheticLexBytes(commit.mac), "rev": commit.revision,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if inventory.target.Epoch == officialspaces.HabitatPinnedEpoch {
		latestBytes = bytes.ReplaceAll(latestBytes, []byte("com.atproto.space.defs"), []byte("network.habitat.space.defs"))
	}
	return string(latestBytes), car
}

func syntheticLtHash(records []officialspaces.SourceRecord) [sha256.Size]byte {
	var state [2048]byte
	for _, record := range records {
		digest := blake3.New(0, nil)
		_, _ = io.WriteString(digest, record.Collection+"/"+record.RKey+"/"+record.CID)
		expanded := make([]byte, len(state))
		_, _ = io.ReadFull(digest.XOF(), expanded)
		for offset := 0; offset < len(state); offset += 2 {
			current := binary.LittleEndian.Uint16(state[offset : offset+2])
			addition := binary.LittleEndian.Uint16(expanded[offset : offset+2])
			binary.LittleEndian.PutUint16(state[offset:offset+2], current+addition)
		}
	}
	return sha256.Sum256(state[:])
}

func syntheticLexBytes(value []byte) map[string]string {
	return map[string]string{"$bytes": base64.RawStdEncoding.EncodeToString(value)}
}

func encodeSyntheticNode(t *testing.T, node datamodel.Node) []byte {
	t.Helper()
	var output bytes.Buffer
	if err := (dagcbor.EncodeOptions{AllowLinks: true, MapSortMode: codec.MapSortMode_RFC7049}).Encode(node, &output); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func appendSyntheticCARBlock(output []byte, blockCID cid.Cid, value []byte) []byte {
	section := append(append([]byte(nil), blockCID.Bytes()...), value...)
	return appendSyntheticCARSection(output, section)
}

func appendSyntheticCARSection(output, value []byte) []byte {
	var prefix [binary.MaxVarintLen64]byte
	size := binary.PutUvarint(prefix[:], uint64(len(value)))
	output = append(output, prefix[:size]...)
	return append(output, value...)
}
