package officialspaces

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"net/http"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/repository"
)

const calendarTestSpace = "at://" + testSpaceDID + "/space/" + calendar.SpaceType + "/shared"

type authorityTestSource struct {
	doer             *scriptedDoer
	acquired, closed int
}

func (s *authorityTestSource) AcquireReader(_ context.Context, target Target) (ScopedDoer, error) {
	if target != (Target{Origin: "https://spaces.example", SpaceURI: calendarTestSpace, RepoDID: testSpaceDID, Epoch: CalendarPinnedEpoch}) {
		return nil, repository.ErrTarget
	}
	s.acquired++
	s.doer.closed = func() { s.closed++ }
	return s.doer, nil
}

type discoveryTestResolver struct {
	key    atcrypto.PublicKey
	calls  []string
	origin string
	err    error
}

func (r *discoveryTestResolver) ResolveRepoSource(_ context.Context, did syntax.DID, fresh bool) (string, atcrypto.PublicKey, error) {
	if !fresh {
		return "", nil, errors.New("stale resolution")
	}
	r.calls = append(r.calls, did.String())
	origin := r.origin
	if origin == "" {
		origin = "https://members.example"
	}
	return origin, r.key, r.err
}
func inventoryEntry(did string, repoRev, spaceRev uint64) map[string]any {
	return map[string]any{"$type": "com.atproto.space.defs#repoWrite", "repo": did, "repoRev": syntax.NewTIDFromInteger(repoRev).String(), "spaceRev": syntax.NewTIDFromInteger(spaceRev).String(), "data": map[string]string{"$bytes": base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{byte(repoRev)}, 32))}}
}
func removedInventoryEntry(did string, spaceRev uint64) map[string]any {
	return map[string]any{"$type": "com.atproto.space.defs#repoRemoved", "repo": did, "spaceRev": syntax.NewTIDFromInteger(spaceRev).String()}
}
func inventoryPage(t *testing.T, entries ...map[string]any) string {
	t.Helper()
	v := map[string]any{"repos": entries}
	if len(entries) == 0 {
		v["repos"] = []any{}
	} else {
		v["cursor"] = entries[len(entries)-1]["spaceRev"]
	}
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}
func newTestAuthority(t *testing.T, doer *scriptedDoer) (*CalendarAuthority, *authorityTestSource, *discoveryTestResolver) {
	t.Helper()
	key, e := atcrypto.GeneratePrivateKeyP256()
	if e != nil {
		t.Fatal(e)
	}
	public, _ := key.PublicKey()
	keys := &discoveryTestResolver{key: public}
	reader := &authorityTestSource{doer: doer}
	client, e := NewCalendarAuthority(CalendarAuthorityConfig{Origin: "https://spaces.example", SpaceURI: calendarTestSpace, Epoch: CalendarPinnedEpoch, RepoSigningKeys: keys}, reader)
	if e != nil {
		t.Fatal(e)
	}
	return client, reader, keys
}
func TestCalendarDiscoveryExhaustsPagesDeduplicatesUpdatesAndResolvesEachDID(t *testing.T) {
	pages := []string{inventoryPage(t, inventoryEntry(testDID, 10, 20)), inventoryPage(t, inventoryEntry(testSpaceDID, 11, 21), inventoryEntry(testDID, 12, 22)), inventoryPage(t)}
	calls := 0
	doer := &scriptedDoer{handle: func(r *http.Request, endpoint string) (*http.Response, error) {
		if endpoint != "com.atproto.space.listWriters" || r.Method != http.MethodGet || r.URL.Query().Get("space") != spaceuri.Wire(calendarTestSpace) || r.URL.Query().Has("repo") || r.URL.Query().Get("limit") != "100" {
			t.Fatal("wrong authority request")
		}
		expectedCursor := ""
		if calls == 1 {
			expectedCursor = syntax.NewTIDFromInteger(20).String()
		}
		if calls == 2 {
			expectedCursor = syntax.NewTIDFromInteger(22).String()
		}
		if r.URL.Query().Get("cursor") != expectedCursor {
			t.Fatal("pagination did not use authority cursor")
		}
		response := jsonResponse(r, http.StatusOK, pages[calls])
		calls++
		return response, nil
	}}
	client, reader, keys := newTestAuthority(t, doer)
	repos, e := client.DiscoverRepositories(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	if len(repos) != 2 || calls != 3 || reader.acquired != 1 || reader.closed != 1 || len(keys.calls) != 2 {
		t.Fatal("incomplete discovery or credential not scoped")
	}
	for _, repo := range repos {
		if repo.Target.Origin != "https://members.example" || repo.Target.SpaceURI != calendarTestSpace || repo.Target.Epoch != CalendarPinnedEpoch {
			t.Fatal("discovered target not independently resolved")
		}
		if repo.Target.RepoDID == testDID && repo.RepoRevision != syntax.NewTIDFromInteger(12).String() {
			t.Fatal("later repo hint did not replace earlier hint")
		}
		if strings.Contains(fmt.Sprintf("%+v %#v", repo, repo), repo.Target.RepoDID) {
			t.Fatal("discovery formatting leaks identity")
		}
	}
}
func TestCalendarDiscoveryAppliesRemovedWritersInRevisionOrder(t *testing.T) {
	for _, readded := range []bool{false, true} {
		t.Run(fmt.Sprint(readded), func(t *testing.T) {
			pages := []string{inventoryPage(t, inventoryEntry(testDID, 10, 20)), inventoryPage(t, removedInventoryEntry(testDID, 21))}
			if readded {
				pages = append(pages, inventoryPage(t, inventoryEntry(testDID, 12, 22)))
			}
			pages = append(pages, inventoryPage(t))
			calls := 0
			client, reader, keys := newTestAuthority(t, &scriptedDoer{handle: func(r *http.Request, _ string) (*http.Response, error) {
				body := pages[calls]
				calls++
				return jsonResponse(r, http.StatusOK, body), nil
			}})
			repos, err := client.DiscoverRepositories(context.Background())
			if err != nil || calls != len(pages) || reader.closed != 1 {
				t.Fatalf("writer updates failed: %v", err)
			}
			if !readded && (len(repos) != 0 || len(keys.calls) != 0) {
				t.Fatal("removed writer was resolved or returned")
			}
			if readded && (len(repos) != 1 || len(keys.calls) != 1 || repos[0].RepoRevision != syntax.NewTIDFromInteger(12).String()) {
				t.Fatal("later write did not restore the writer")
			}
		})
	}
}
func TestCalendarDiscoveryAcceptsOptionalPreviousRevision(t *testing.T) {
	write := inventoryEntry(testDID, 10, 20)
	removed := removedInventoryEntry(testDID, 21)
	for _, entry := range []map[string]any{write, removed} {
		entry["prevSpaceRev"] = syntax.NewTIDFromInteger(19).String()
		if _, _, err := decodeCalendarRepositories([]byte(inventoryPage(t, entry))); err != nil {
			t.Fatalf("valid previous revision rejected: %v", err)
		}
		for _, invalid := range []any{nil, 42, "", "bad"} {
			entry["prevSpaceRev"] = invalid
			if _, _, err := decodeCalendarRepositories([]byte(inventoryPage(t, entry))); !errors.Is(err, ErrCalendarDiscovery) {
				t.Fatal("invalid previous revision accepted")
			}
		}
	}
}
func TestCalendarDiscoveryRejectsMalformedIncompleteAndUnboundedInventory(t *testing.T) {
	good := inventoryPage(t, inventoryEntry(testDID, 10, 20))
	invalid := map[string]string{
		"missing": `{}`, "null repos": `{"repos":null}`, "terminal cursor": `{"repos":[],"cursor":"2222222222222"}`,
		"wrong cursor":              strings.Replace(good, `"cursor":"`+syntax.NewTIDFromInteger(20).String()+`"`, `"cursor":"`+syntax.NewTIDFromInteger(21).String()+`"`, 1),
		"duplicate root":            strings.Replace(good, `"repos":`, `"repos":[],"repos":`, 1),
		"duplicate did":             strings.Replace(good, `"repo":`, `"repo":"`+testSpaceDID+`","repo":`, 1),
		"case folded":               strings.Replace(good, `"repos":`, `"Repos":`, 1),
		"bad did":                   strings.Replace(good, testDID, "not-a-did", 1),
		"bad revision":              strings.Replace(good, `"repoRev":"`+syntax.NewTIDFromInteger(10).String()+`"`, `"repoRev":"bad"`, 1),
		"bad hash":                  strings.Replace(good, base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{10}, 32)), "YWJj", 1),
		"extra field":               strings.Replace(good, `"repo":`, `"secret":"SECRET","repo":`, 1),
		"unknown type":              strings.Replace(good, "com.atproto.space.defs#repoWrite", "com.atproto.space.defs#unknown", 1),
		"missing type":              strings.Replace(good, `"$type":"com.atproto.space.defs#repoWrite",`, "", 1),
		"removed with write fields": strings.Replace(good, "com.atproto.space.defs#repoWrite", "com.atproto.space.defs#repoRemoved", 1),
	}
	for name, body := range invalid {
		t.Run(name, func(t *testing.T) {
			client, reader, _ := newTestAuthority(t, &scriptedDoer{handle: func(r *http.Request, _ string) (*http.Response, error) {
				return jsonResponse(r, http.StatusOK, body), nil
			}})
			repos, e := client.DiscoverRepositories(context.Background())
			if !errors.Is(e, ErrCalendarDiscovery) || repos != nil || reader.closed != 1 || strings.Contains(fmt.Sprint(e), "SECRET") {
				t.Fatalf("malformed inventory result: %v", e)
			}
		})
	}
	t.Run("repeated cursor", func(t *testing.T) {
		calls := 0
		client, reader, _ := newTestAuthority(t, &scriptedDoer{handle: func(r *http.Request, _ string) (*http.Response, error) {
			calls++
			return jsonResponse(r, http.StatusOK, good), nil
		}})
		if repos, e := client.DiscoverRepositories(context.Background()); !errors.Is(e, ErrCalendarDiscovery) || repos != nil || calls != 2 || reader.closed != 1 {
			t.Fatal("repeated cursor accepted")
		}
	})
	t.Run("oversized page", func(t *testing.T) {
		entries := []map[string]any{}
		for i := 0; i < 101; i++ {
			entries = append(entries, inventoryEntry(fmt.Sprintf("did:web:writer-%d.example", i), uint64(i+1), uint64(i+1)))
		}
		client, _, _ := newTestAuthority(t, &scriptedDoer{handle: func(r *http.Request, _ string) (*http.Response, error) {
			return jsonResponse(r, http.StatusOK, inventoryPage(t, entries...)), nil
		}})
		if repos, e := client.DiscoverRepositories(context.Background()); !errors.Is(e, ErrCalendarDiscovery) || repos != nil {
			t.Fatal("unbounded inventory accepted")
		}
	})
	t.Run("too many distinct writers across pages", func(t *testing.T) {
		entries := make([]map[string]any, 100)
		for i := range entries {
			entries[i] = inventoryEntry(fmt.Sprintf("did:web:writer-%d.example", i), uint64(i+1), uint64(i+1))
		}
		pages := []string{inventoryPage(t, entries...), inventoryPage(t, inventoryEntry("did:web:extra.example", 101, 101))}
		calls := 0
		client, reader, keys := newTestAuthority(t, &scriptedDoer{handle: func(r *http.Request, _ string) (*http.Response, error) {
			body := pages[calls]
			calls++
			return jsonResponse(r, http.StatusOK, body), nil
		}})
		if repos, e := client.DiscoverRepositories(context.Background()); !errors.Is(e, ErrCalendarDiscovery) || repos != nil || calls != 2 || reader.closed != 1 || len(keys.calls) != 0 {
			t.Fatal("unbounded writer directory accepted")
		}
	})
}
func TestCalendarDiscoveryRejectsUnresolvedKeysAndUnsafeOrigins(t *testing.T) {
	for _, failure := range []struct {
		origin     string
		missingKey bool
		err        error
	}{{origin: "http://public.example"}, {missingKey: true}, {err: errors.New("SECRET-RESOLVER")}} {
		calls := 0
		client, reader, keys := newTestAuthority(t, &scriptedDoer{handle: func(r *http.Request, _ string) (*http.Response, error) {
			calls++
			body := inventoryPage(t)
			if calls == 1 {
				body = inventoryPage(t, inventoryEntry(testDID, 10, 20))
			}
			return jsonResponse(r, http.StatusOK, body), nil
		}})
		keys.origin = failure.origin
		keys.err = failure.err
		if failure.missingKey {
			keys.key = nil
		}
		repos, e := client.DiscoverRepositories(context.Background())
		if !errors.Is(e, ErrCalendarDiscovery) || repos != nil || reader.closed != 1 || strings.Contains(fmt.Sprint(e), "SECRET") {
			t.Fatal("unsafe discovery resolution accepted")
		}
	}
}

func TestCalendarDiscoveryRequiresExactConfiguration(t *testing.T) {
	key, e := atcrypto.GeneratePrivateKeyP256()
	if e != nil {
		t.Fatal(e)
	}
	public, _ := key.PublicKey()
	valid := CalendarAuthorityConfig{Origin: "https://spaces.example", SpaceURI: calendarTestSpace, Epoch: CalendarPinnedEpoch, RepoSigningKeys: &discoveryTestResolver{key: public}}
	reader := &authorityTestSource{}
	for _, alter := range []func(*CalendarAuthorityConfig){
		func(c *CalendarAuthorityConfig) { c.SpaceURI = testSpaceURI },
		func(c *CalendarAuthorityConfig) { c.Epoch = PinnedEpoch },
		func(c *CalendarAuthorityConfig) { c.Origin = "http://public.example"; c.AllowHTTP = true },
		func(c *CalendarAuthorityConfig) { c.SpaceURI = strings.TrimSuffix(calendarTestSpace, "shared") + "*" },
		func(c *CalendarAuthorityConfig) { c.RepoSigningKeys = nil },
	} {
		c := valid
		alter(&c)
		if _, e := NewCalendarAuthority(c, reader); e == nil {
			t.Fatal("unsafe calendar authority configuration accepted")
		}
	}
	if _, e := NewCalendarAuthority(valid, nil); e == nil {
		t.Fatal("missing reader accepted")
	}
}
func TestCalendarDiscoveryClosesAndRedactsFailedReads(t *testing.T) {
	for name, handler := range map[string]func(*http.Request, string) (*http.Response, error){
		"transport": func(_ *http.Request, _ string) (*http.Response, error) { return nil, errors.New("SECRET-TRANSPORT") },
		"provider": func(r *http.Request, _ string) (*http.Response, error) {
			return jsonResponse(r, http.StatusForbidden, `{"error":"PrivateData","message":"SECRET-PROVIDER"}`), nil
		},
		"oversized": func(r *http.Request, _ string) (*http.Response, error) {
			return jsonResponse(r, http.StatusOK, strings.Repeat(" ", maxJSONResponse+1)), nil
		},
		"retargeted": func(r *http.Request, _ string) (*http.Response, error) {
			response := jsonResponse(r, http.StatusOK, `{"repos":[]}`)
			copy := r.Clone(r.Context())
			copy.URL.Host = "foreign.example"
			response.Request = copy
			return response, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			client, reader, _ := newTestAuthority(t, &scriptedDoer{handle: handler})
			repos, e := client.DiscoverRepositories(context.Background())
			if !errors.Is(e, ErrCalendarDiscovery) || repos != nil || reader.closed != 1 || strings.Contains(fmt.Sprint(e), "SECRET") {
				t.Fatal("discovery failure leaked data or retained reader")
			}
		})
	}
}
func TestCalendarDiscoveryRejectsMissingTerminalPage(t *testing.T) {
	calls := 0
	client, reader, keys := newTestAuthority(t, &scriptedDoer{handle: func(r *http.Request, _ string) (*http.Response, error) {
		calls++
		return jsonResponse(r, http.StatusOK, inventoryPage(t, inventoryEntry(testDID, uint64(calls), uint64(calls)))), nil
	}})
	repos, e := client.DiscoverRepositories(context.Background())
	if !errors.Is(e, ErrCalendarDiscovery) || repos != nil || calls != 100 || reader.closed != 1 || len(keys.calls) != 0 {
		t.Fatal("nonterminal discovery was accepted")
	}
}
func FuzzCalendarInventoryJSON(f *testing.F) {
	f.Add([]byte(`{"repos":[]}`))
	f.Add([]byte(`{"repos":null,"cursor":"bad"}`))
	f.Add([]byte(`{"repos":[{"repo":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb","repoRev":"2222222222223","spaceRev":"2222222222224","data":{"$bytes":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}],"cursor":"2222222222224"}`))
	f.Fuzz(func(t *testing.T, value []byte) {
		if len(value) > maxJSONResponse {
			t.Skip()
		}
		_, _, _ = decodeCalendarRepositories(value)
	})
}
