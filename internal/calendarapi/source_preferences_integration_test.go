package calendarapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"io"
	"net/http"
	"sort"
	"sync"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/calendarmembership"
	"github.com/comail-atproto/space-host/internal/calendarstate"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/ipfs/go-cid"
	"github.com/ipld/go-ipld-prime/codec"
	"github.com/ipld/go-ipld-prime/codec/dagcbor"
	"github.com/ipld/go-ipld-prime/datamodel"
	"github.com/ipld/go-ipld-prime/fluent"
	cidlink "github.com/ipld/go-ipld-prime/linking/cid"
	"github.com/ipld/go-ipld-prime/node/basicnode"
	"github.com/multiformats/go-multihash"
	"lukechampine.com/blake3"
)

const sourceAPITestActor = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

func TestUnconfiguredSourcePreferencesAreAbsent(t *testing.T) {
	backend := &CanonicalBackend{}
	if _, err := backend.Sources(context.Background(), Actor{DID: sourceAPITestActor, Owner: true}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unconfigured optional source must be absent, got %v", err)
	}
}

func TestSourcePreferencesCalendarUsesAuthenticatedActorPrivateRepository(t *testing.T) {
	ctx := context.Background()
	owner := newSourceAPITestProvider(t, sourceAPITestActor)
	other := newSourceAPITestProvider(t, "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb")
	ownerConfig := newSourceAPIActorConfig(t, owner)
	otherConfig := newSourceAPIActorConfig(t, other)
	ownerAPI, err := NewSourcePreferencesCalendar("at://"+sourceAPITestActor+"/space/email.atmos.calendarPrototype/shared", sourceAPITestActor, "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", ownerConfig, otherConfig)
	if err != nil {
		t.Fatal(err)
	}
	ownerActor := Actor{DID: sourceAPITestActor, Owner: true}
	first, err := ownerAPI.Read(ctx, ownerActor, nil)
	if err != nil || len(first.Sources) != 1 || !first.Sources[0].Enabled || first.State == "" {
		t.Fatal("actor source catalog did not recover from the authenticated complete repository", first, err)
	}

	owner.loseNextWrite = true
	requested := false
	updated, err := ownerAPI.Update(ctx, ownerActor, nil, SourcePreferenceRequest{RequestID: "source-pref-request-0001", BaseState: first.State, Enabled: &requested})
	if err != nil || updated.ActorDID != sourceAPITestActor || updated.Sources[0].Enabled || owner.writeCount != 1 {
		t.Fatal("lost write response was not recovered from canonical CAR", updated, owner.writeCount, err)
	}

	// A process restart sees only the canonical records. The exact retry after a
	// later accepted update returns current state without writing again.
	restarted, err := NewSourcePreferencesCalendar("at://"+sourceAPITestActor+"/space/email.atmos.calendarPrototype/shared", sourceAPITestActor, "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", newSourceAPIActorConfig(t, owner), otherConfig)
	if err != nil {
		t.Fatal(err)
	}
	changed := true
	later, err := restarted.Update(ctx, ownerActor, nil, SourcePreferenceRequest{RequestID: "source-pref-request-0002", BaseState: updated.State, Enabled: &changed})
	if err != nil || !later.Sources[0].Enabled || owner.writeCount != 2 {
		t.Fatal("subsequent preference write failed", later, owner.writeCount, err)
	}
	retry, err := restarted.Update(ctx, ownerActor, nil, SourcePreferenceRequest{RequestID: "source-pref-request-0001", BaseState: first.State, Enabled: &requested})
	if err != nil || !retry.Sources[0].Enabled || retry.State != later.State || owner.writeCount != 2 {
		t.Fatal("exact retry after restart did not return current canonical catalog", retry, owner.writeCount, err)
	}

	otherCatalog, err := ownerAPI.Read(ctx, Actor{DID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"}, nil)
	if err != nil || !otherCatalog.Sources[0].Enabled || otherCatalog.State == later.State {
		t.Fatal("one actor's preference changed the other actor's personal Space", otherCatalog, err)
	}
	if len(owner.records) != 4 || len(other.records) != 0 {
		t.Fatal("source changes escaped the actor's source-only namespace", len(owner.records), len(other.records))
	}

	owner.readerDenied = true
	if _, err := restarted.Read(ctx, ownerActor, nil); !IsAuthorizationRequired(err) {
		t.Fatal("revoked source read grant did not request the exact source profile", err)
	} else {
		var required authorizationRequiredError
		if !errors.As(err, &required) || required.profile != "owner-source" {
			t.Fatal("revoked source grant selected another OAuth profile", err)
		}
	}
	owner.readerDenied = false
	owner.foreignACL = true
	if _, err := restarted.Read(ctx, ownerActor, nil); !errors.Is(err, ErrAccess) {
		t.Fatal("foreign actor in personal ACL did not fail closed", err)
	}
}

type sourceAPITestProvider struct {
	target                   officialspaces.Target
	actor                    string
	privateKey               atcrypto.PrivateKey
	records                  map[string]json.RawMessage
	mu                       sync.Mutex
	writeCount               int
	loseNextWrite            bool
	denyReaderAfterNextWrite bool
	readerDenied             bool
	foreignACL               bool
}

func newSourceAPITestProvider(t *testing.T, actor string) *sourceAPITestProvider {
	t.Helper()
	space := "at://" + actor + "/space/" + calendar.PersonalSpaceType + "/source-test"
	private, err := atcrypto.ParsePrivateBytesP256(bytes.Repeat([]byte{0x41}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return &sourceAPITestProvider{target: officialspaces.Target{Origin: "https://spaces.example", SpaceURI: space, RepoDID: actor, Epoch: officialspaces.CalendarPersonalSourcesPinnedEpoch}, actor: actor, privateKey: private, records: map[string]json.RawMessage{}}
}

func newSourceAPIActorConfig(t *testing.T, provider *sourceAPITestProvider) SourceActorConfig {
	t.Helper()
	client, err := officialspaces.NewCalendarPersonalSources(officialspaces.Config{
		Origin: provider.target.Origin, SpaceAuthorityDID: provider.actor, RepoDID: provider.actor,
		SpaceKey: "source-test", Epoch: provider.target.Epoch, AllowHTTP: false,
		RepoSigningKeys:            sourceAPIKeyResolver{provider: provider},
		ApplicationRecordValidator: calendarstate.ValidateSourcePreferenceCreate,
	}, sourceAPIProviderSource{provider: provider}, sourceAPIProviderSource{provider: provider})
	if err != nil {
		t.Fatal(err)
	}
	acl, err := calendarmembership.NewPersonal(calendarmembership.Config{Origin: provider.target.Origin, SpaceURI: provider.target.SpaceURI, Epoch: provider.target.Epoch}, provider.actor, sourceAPIACLDoer{provider: provider})
	if err != nil {
		t.Fatal(err)
	}
	return SourceActorConfig{Client: client, ACL: acl}
}

type sourceAPIKeyResolver struct{ provider *sourceAPITestProvider }

func (r sourceAPIKeyResolver) ResolveRepoSource(_ context.Context, did syntax.DID, _ bool) (string, atcrypto.PublicKey, error) {
	if r.provider == nil || did.String() != r.provider.actor {
		return "", nil, errors.New("unexpected test repository DID")
	}
	key, err := r.provider.privateKey.PublicKey()
	return r.provider.target.Origin, key, err
}

type sourceAPIProviderSource struct{ provider *sourceAPITestProvider }

func (s sourceAPIProviderSource) AcquireWriter(_ context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	if target != s.provider.target {
		return nil, errors.New("unexpected source writer target")
	}
	return sourceAPIProviderDoer{provider: s.provider}, nil
}

func (s sourceAPIProviderSource) AcquireReader(_ context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	if target != s.provider.target {
		return nil, errors.New("unexpected source reader target")
	}
	return sourceAPIProviderDoer{provider: s.provider}, nil
}

type sourceAPIProviderDoer struct{ provider *sourceAPITestProvider }

func (d sourceAPIProviderDoer) Close() {}

func (d sourceAPIProviderDoer) Do(_ context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	p := d.provider
	p.mu.Lock()
	defer p.mu.Unlock()
	switch endpoint {
	case "com.atproto.space.getLatestCommit":
		if p.readerDenied {
			return nil, officialspaces.ErrReauthorizationRequired
		}
		return sourceAPIResponse(request, http.StatusOK, "application/json", p.latestJSON()), nil
	case "com.atproto.space.getRepo":
		if p.readerDenied {
			return nil, officialspaces.ErrReauthorizationRequired
		}
		return sourceAPIResponse(request, http.StatusOK, "application/vnd.ipld.car", p.car()), nil
	case "com.atproto.space.applyWrites":
		var input struct {
			Space    string `json:"space"`
			Repo     string `json:"repo"`
			Validate bool   `json:"validate"`
			Writes   []struct {
				Collection string          `json:"collection"`
				RKey       string          `json:"rkey"`
				Value      json.RawMessage `json:"value"`
			} `json:"writes"`
		}
		if json.NewDecoder(request.Body).Decode(&input) != nil || input.Space != spaceuri.Wire(p.target.SpaceURI) || input.Repo != p.actor || input.Validate || len(input.Writes) != 2 {
			return sourceAPIResponse(request, http.StatusBadRequest, "application/json", []byte(`{"error":"InvalidRequest"}`)), nil
		}
		results := make([]map[string]string, 0, len(input.Writes))
		for _, write := range input.Writes {
			allowedCollection := write.Collection == calendar.PersonalSourcesCollection
			if p.target.Epoch == contacts.PinnedEpoch {
				allowedCollection = contacts.AllowedCollection(write.Collection)
			}
			if !allowedCollection || write.RKey == "" || p.records[write.Collection+"/"+write.RKey] != nil {
				return sourceAPIResponse(request, http.StatusBadRequest, "application/json", []byte(`{"error":"RecordAlreadyExists"}`)), nil
			}
			p.records[write.Collection+"/"+write.RKey] = append(json.RawMessage(nil), write.Value...)
			results = append(results, map[string]string{"$type": "com.atproto.space.applyWrites#createResult", "uri": spaceuri.Wire(p.target.SpaceURI) + "/" + p.actor + "/" + write.Collection + "/" + write.RKey, "cid": "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
		}
		p.writeCount++
		if p.denyReaderAfterNextWrite {
			p.denyReaderAfterNextWrite = false
			p.readerDenied = true
		}
		if p.loseNextWrite {
			p.loseNextWrite = false
			return sourceAPIResponse(request, http.StatusInternalServerError, "application/json", []byte(`{"error":"TransientFailure"}`)), nil
		}
		body, _ := json.Marshal(map[string]any{"results": results})
		return sourceAPIResponse(request, http.StatusOK, "application/json", body), nil
	default:
		return nil, fmt.Errorf("unexpected source provider endpoint %s", endpoint)
	}
}

type sourceAPIACLDoer struct{ provider *sourceAPITestProvider }

func (d sourceAPIACLDoer) Do(_ context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	p := d.provider
	switch endpoint {
	case "com.atproto.space.getSpace":
		body, _ := json.Marshal(map[string]any{"uri": spaceuri.Wire(p.target.SpaceURI), "policy": map[string]string{"$type": "com.atproto.memberspace.policy"}})
		return sourceAPIResponse(request, http.StatusOK, "application/json", body), nil
	case "com.atproto.memberspace.listMembers":
		members := []map[string]any{{"did": p.actor, "read": true, "write": true}}
		if p.foreignACL {
			members = append(members, map[string]any{"did": "did:plc:dddddddddddddddddddddddd", "read": false, "write": false})
		}
		body, _ := json.Marshal(map[string]any{"members": members})
		return sourceAPIResponse(request, http.StatusOK, "application/json", body), nil
	default:
		return nil, fmt.Errorf("unexpected personal ACL endpoint %s", endpoint)
	}
}

func sourceAPIResponse(request *http.Request, status int, contentType string, body []byte) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {contentType}}, Body: io.NopCloser(bytes.NewReader(body)), Request: request}
}

func (p *sourceAPITestProvider) latestJSON() []byte {
	commit := p.signedCommit()
	body, _ := json.Marshal(map[string]any{"commit": map[string]any{"$type": "com.atproto.space.defs#signedCommit", "ver": 1, "hash": map[string]string{"$bytes": encodeBase64(commit.hash)}, "ikm": map[string]string{"$bytes": encodeBase64(commit.ikm)}, "sig": map[string]string{"$bytes": encodeBase64(commit.signature)}, "mac": map[string]string{"$bytes": encodeBase64(commit.mac)}, "rev": commit.revision}})
	return body
}

func (p *sourceAPITestProvider) car() []byte {
	commit := p.signedCommit()
	commitBytes := sourceAPIDAGCBOR(sourceAPINode(map[string]any{"ver": int64(1), "hash": commit.hash, "ikm": commit.ikm, "sig": commit.signature, "mac": commit.mac, "rev": commit.revision}))
	commitCID := sourceAPICID(commitBytes)
	blocks := []sourceAPIBlock{{cid: commitCID, value: commitBytes}}
	paths := make([]string, 0, len(p.records))
	for path := range p.records {
		paths = append(paths, path)
	}
	sort.Slice(paths, func(i, j int) bool {
		return len(paths[i]) < len(paths[j]) || len(paths[i]) == len(paths[j]) && paths[i] < paths[j]
	})
	links := map[string]any{}
	for _, path := range paths {
		var value any
		_ = json.Unmarshal(p.records[path], &value)
		encoded := sourceAPIDAGCBOR(sourceAPINode(value))
		cidValue := sourceAPICID(encoded)
		blocks = append(blocks, sourceAPIBlock{cid: cidValue, value: encoded})
		links[path] = cidlink.Link{Cid: cidValue}
	}
	index := sourceAPIDAGCBOR(sourceAPINode(links))
	indexCID := sourceAPICID(index)
	blocks = append([]sourceAPIBlock{{cid: commitCID, value: commitBytes}, {cid: indexCID, value: index}}, blocks[1:]...)
	return sourceAPIEncodeCAR([]cid.Cid{commitCID, indexCID}, blocks)
}

type sourceAPICommit struct {
	hash, ikm, signature, mac []byte
	revision                  string
}

func (p *sourceAPITestProvider) signedCommit() sourceAPICommit {
	paths := make([]string, 0, len(p.records))
	for path := range p.records {
		paths = append(paths, path)
	}
	sort.Slice(paths, func(i, j int) bool {
		return len(paths[i]) < len(paths[j]) || len(paths[i]) == len(paths[j]) && paths[i] < paths[j]
	})
	items := make([]string, 0, len(paths))
	for _, path := range paths {
		var value any
		_ = json.Unmarshal(p.records[path], &value)
		items = append(items, path+"/"+sourceAPICID(sourceAPIDAGCBOR(sourceAPINode(value))).String())
	}
	hashValue := sourceAPILtHash(items)
	ikm := bytes.Repeat([]byte{0x33}, sha256.Size)
	revision := syntax.NewTIDFromInteger(uint64(p.writeCount + 1)).String()
	contextBytes := sourceAPICommitContext(p.target.SpaceURI, p.actor, revision, ikm)
	signature, _ := p.privateKey.HashAndSign(contextBytes)
	mac := sourceAPIMAC(ikm, contextBytes, hashValue[:])
	return sourceAPICommit{hash: hashValue[:], ikm: ikm, signature: signature, mac: mac, revision: revision}
}

// These helpers build a signed fixture CAR so the service test exercises the
// production provider reader and complete-inventory verifier.
func sourceAPINode(value any) datamodel.Node {
	switch item := value.(type) {
	case map[string]any:
		return fluent.MustBuildMap(basicnode.Prototype.Any, int64(len(item)), func(ma fluent.MapAssembler) {
			keys := make([]string, 0, len(item))
			for key := range item {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				ma.AssembleEntry(key).AssignNode(sourceAPINode(item[key]))
			}
		})
	case []any:
		return fluent.MustBuildList(basicnode.Prototype.Any, int64(len(item)), func(la fluent.ListAssembler) {
			for _, value := range item {
				la.AssembleValue().AssignNode(sourceAPINode(value))
			}
		})
	case json.Number:
		n, _ := item.Int64()
		return basicnode.NewInt(n)
	case float64:
		return basicnode.NewInt(int64(item))
	case int64:
		return basicnode.NewInt(item)
	case string:
		return basicnode.NewString(item)
	case bool:
		return basicnode.NewBool(item)
	case []byte:
		return basicnode.NewBytes(item)
	case cidlink.Link:
		return basicnode.NewLink(item)
	case nil:
		builder := basicnode.Prototype.Any.NewBuilder()
		if err := builder.AssignNull(); err != nil {
			panic(err)
		}
		return builder.Build()
	default:
		panic(fmt.Sprintf("unsupported test CAR value %T", value))
	}
}

func sourceAPIDAGCBOR(node datamodel.Node) []byte {
	var buffer bytes.Buffer
	if err := (dagcbor.EncodeOptions{AllowLinks: true, MapSortMode: codec.MapSortMode_RFC7049}).Encode(node, &buffer); err != nil {
		panic(err)
	}
	return buffer.Bytes()
}

func sourceAPICID(value []byte) cid.Cid {
	result, err := (cid.Prefix{Version: 1, Codec: cid.DagCBOR, MhType: multihash.SHA2_256, MhLength: -1}).Sum(value)
	if err != nil {
		panic(err)
	}
	return result
}

type sourceAPIBlock struct {
	cid   cid.Cid
	value []byte
}

func sourceAPIEncodeCAR(roots []cid.Cid, blocks []sourceAPIBlock) []byte {
	header := sourceAPIDAGCBOR(sourceAPINode(map[string]any{"roots": func() []any {
		out := make([]any, len(roots))
		for i, root := range roots {
			out[i] = cidlink.Link{Cid: root}
		}
		return out
	}(), "version": int64(1)}))
	output := sourceAPIAppendSection(nil, header)
	for _, block := range blocks {
		output = sourceAPIAppendSection(output, append(append([]byte(nil), block.cid.Bytes()...), block.value...))
	}
	return output
}

func sourceAPIAppendSection(out, section []byte) []byte {
	var prefix [binary.MaxVarintLen64]byte
	length := binary.PutUvarint(prefix[:], uint64(len(section)))
	out = append(out, prefix[:length]...)
	return append(out, section...)
}

func sourceAPILtHash(items []string) [sha256.Size]byte {
	var state [2048]byte
	for _, item := range items {
		digest := blake3.New(0, nil)
		_, _ = io.WriteString(digest, item)
		xof := digest.XOF()
		var expanded [2048]byte
		_, _ = io.ReadFull(xof, expanded[:])
		for offset := 0; offset < len(state); offset += 2 {
			current := binary.LittleEndian.Uint16(state[offset : offset+2])
			add := binary.LittleEndian.Uint16(expanded[offset : offset+2])
			binary.LittleEndian.PutUint16(state[offset:offset+2], current+add)
		}
	}
	return sha256.Sum256(state[:])
}

func sourceAPICommitContext(space, actor, revision string, ikm []byte) []byte {
	result := append([]byte(nil), []byte("atproto-space-v1")...)
	for _, part := range [][]byte{[]byte(space), []byte(actor), []byte(revision), ikm} {
		result = binary.BigEndian.AppendUint16(result, uint16(len(part)))
		result = append(result, part...)
	}
	return result
}

func sourceAPIMAC(ikm, contextBytes, hashValue []byte) []byte {
	expand := hmac.New(sha256.New, ikm)
	_, _ = expand.Write(contextBytes)
	_, _ = expand.Write([]byte{1})
	key := expand.Sum(nil)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(hashValue)
	return mac.Sum(nil)
}

func encodeBase64(value []byte) string { return base64.RawStdEncoding.EncodeToString(value) }
