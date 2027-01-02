package spaceprovision

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/mailbox"
)

const (
	testDID          = "did:plc:rfwhywgeym2ek7ioeyxkvsn6"
	testSpaceURI     = "at://did:plc:rfwhywgeym2ek7ioeyxkvsn6/space/email.atmos.mailbox/primary"
	testWireSpaceURI = "at:space/did:plc:rfwhywgeym2ek7ioeyxkvsn6/email.atmos.mailbox/primary"
)

func TestEnsureCreatesExactPrivateOpenMailboxAndIsIdempotent(t *testing.T) {
	for _, refField := range []string{"uri", "space"} {
		t.Run(refField, func(t *testing.T) {
			created := false
			doer := scriptedDoer{handle: func(request *http.Request, endpoint string) *http.Response {
				switch endpoint {
				case createSpaceEndpoint:
					body, _ := io.ReadAll(request.Body)
					want := `{"spaceType":"email.atmos.mailbox","skey":"primary","policy":{"$type":"com.atproto.memberspace.policy"}}`
					if request.Method != http.MethodPost || request.URL.RawQuery != "" || string(body) != want {
						t.Errorf("create request = %s %s %s", request.Method, request.URL.String(), body)
					}
					if created {
						return jsonResponse(request, http.StatusBadRequest, `{"error":"SpaceAlreadyExists","message":"synthetic"}`)
					}
					created = true
					return jsonResponse(request, http.StatusOK, `{"`+refField+`":"`+testWireSpaceURI+`"}`)
				case getSpaceEndpoint:
					if request.Method != http.MethodGet || request.URL.Query().Get("space") != testWireSpaceURI || len(request.URL.Query()) != 1 {
						t.Errorf("get request = %s %s", request.Method, request.URL.String())
					}
					return jsonResponse(request, http.StatusOK, `{"`+refField+`":"`+testWireSpaceURI+`","policy":{"$type":"com.atproto.memberspace.policy"}}`)
				case listMembersEndpoint:
					if request.Method != http.MethodGet || request.URL.Query().Get("space") != testWireSpaceURI || request.URL.Query().Get("limit") != "100" || len(request.URL.Query()) != 2 {
						t.Errorf("members request = %s %s", request.Method, request.URL.String())
					}
					return jsonResponse(request, http.StatusOK, `{"members":[]}`)
				default:
					t.Fatalf("unexpected endpoint %q", endpoint)
					return nil
				}
			}}
			client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
			if err != nil {
				t.Fatal(err)
			}
			first, err := client.Ensure(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			second, err := client.Ensure(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if !first.Created || second.Created || first.SpaceURI != testSpaceURI || second.SpaceURI != testSpaceURI || len(doer.endpoints) != 6 {
				t.Fatalf("first=%#v second=%#v endpoints=%v", first, second, doer.endpoints)
			}
		})
	}
}

func TestBlackskyMailboxSetup(t *testing.T) {
	const created = `{"space":"` + testWireSpaceURI + `","uri":"` + testSpaceURI + `"}`
	const found = `{"space":"` + testWireSpaceURI + `","uri":"` + testWireSpaceURI + `",
		"policy":{"$type":"com.atproto.memberspace.policy"},
		"config":{"$type":"com.atproto.simplespace.defs#config","policy":"member-list","appAccess":{"$type":"com.atproto.simplespace.defs#appAccessOpen"}}}`
	for _, test := range []struct {
		name, create, get string
		wantOK            bool
	}{
		{"new mailbox", created, found, true},
		{"existing mailbox", "", found, true},
		{"wrong create alias", strings.Replace(created, testSpaceURI, testSpaceURI+"x", 1), found, false},
		{"wrong lookup target", "", strings.Replace(found, testWireSpaceURI, testWireSpaceURI+"x", 1), false},
		{"public legacy policy", "", strings.Replace(found, "member-list", "public", 1), false},
		{"public current policy", "", strings.Replace(found, `"policy":{`, `"policy":{"publicRead":true,`, 1), false},
		{"restricted apps", "", strings.Replace(found, "appAccessOpen", "appAccessAllowList", 1), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			doer := scriptedDoer{handle: func(r *http.Request, endpoint string) *http.Response {
				switch endpoint {
				case createSpaceEndpoint:
					return jsonResponse(r, http.StatusOK, test.create)
				case getSpaceEndpoint:
					return jsonResponse(r, http.StatusOK, test.get)
				case listMembersEndpoint:
					return jsonResponse(r, http.StatusOK, `{"members":[]}`)
				default:
					t.Fatalf("unexpected endpoint %q", endpoint)
					return nil
				}
			}}
			client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
			if err != nil {
				t.Fatal(err)
			}
			if test.create != "" {
				_, err = client.Ensure(t.Context())
			} else {
				err = client.Verify(t.Context())
			}
			if (err == nil) != test.wantOK {
				t.Fatalf("mailbox setup error = %v", err)
			}
		})
	}
}

func TestVerifyRecognizesOnlyPinnedSpaceNotFoundResponse(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		body   string
		absent bool
	}{
		{name: "pinned missing space", status: http.StatusBadRequest, body: `{"error":"SpaceNotFound"}`, absent: true},
		{name: "not found missing space", status: http.StatusNotFound, body: `{"error":"SpaceNotFound"}`, absent: true},
		{name: "wrong error", status: http.StatusBadRequest, body: `{"error":"Denied"}`},
		{name: "not found unknown method", status: http.StatusNotFound, body: `{"error":"UnknownXRPCMethod"}`},
		{name: "not found invalid request", status: http.StatusNotFound, body: `{"error":"InvalidRequest"}`},
		{name: "bare proxy not found", status: http.StatusNotFound, body: `not found`},
		{name: "empty not found", status: http.StatusNotFound, body: ``},
		{name: "wrong status with missing code", status: http.StatusForbidden, body: `{"error":"SpaceNotFound"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			doer := scriptedDoer{handle: func(request *http.Request, endpoint string) *http.Response {
				if endpoint != getSpaceEndpoint || request.Method != http.MethodGet {
					t.Fatalf("unexpected verification request %s %s", request.Method, endpoint)
				}
				return jsonResponse(request, test.status, test.body)
			}}
			client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
			if err != nil {
				t.Fatal(err)
			}
			err = client.Verify(context.Background())
			if errors.Is(err, ErrSpaceNotFound) != test.absent {
				t.Fatalf("Verify error = %v, want absent=%t", err, test.absent)
			}
		})
	}
}

// The PDS of a Blacksky member answered the first lookup of a new mailbox with
// HTTP 500, where other PDSs say SpaceNotFound.
func TestOpenCreatesASpaceThatALookupCannotFind(t *testing.T) {
	const private = `{"$type":"com.atproto.memberspace.policy"}`
	const public = `{"$type":"com.atproto.memberspace.policy","publicRead":true}`
	for _, test := range []struct {
		name, code   string
		status       int
		nonceMissing bool
		exists, stay bool
		policy       string
		creates      int
		wantStep     string
		wantOK       bool
	}{
		{"missing", "SpaceNotFound", 400, false, false, false, private, 1, "", true},
		{"missing with 404", "SpaceNotFound", 404, false, false, false, private, 1, "", true},
		{"missing with 404 and no nonce", "SpaceNotFound", 404, true, false, false, private, 1, "", true},
		{"not found with other error and no nonce", "InvalidRequest", 404, true, false, false, private, 0, "get", false},
		{"missing on Blacksky", "InternalServerError", 500, false, false, false, private, 1, "", true},
		{"the PDS is broken", "InternalServerError", 500, false, true, true, private, 1, "get", false},
		{"another app opened the Space", "InternalServerError", 500, false, false, false, public, 1, "", false},
		{"existing", "", 0, false, true, false, private, 0, "", true},
		{"existing for others to read", "", 0, false, true, false, public, 0, "", false},
		{"gateway", "", 502, false, false, false, private, 0, "get", false},
		{"busy", "", 503, false, false, false, private, 0, "get", false},
		{"no access", "InsufficientScope", 403, false, false, false, private, 0, "get", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			creates, exists := 0, test.exists
			doer := doerFunc(func(r *http.Request, endpoint string) (*http.Response, error) {
				switch endpoint {
				case createSpaceEndpoint:
					creates++
					if exists {
						return jsonResponse(r, 400, `{"error":"SpaceAlreadyExists"}`), nil
					}
					exists = true
					return jsonResponse(r, 200, `{"space":"`+testWireSpaceURI+`"}`), nil
				case getSpaceEndpoint:
					if test.status != 0 && (!exists || test.stay) {
						if test.nonceMissing {
							return nil, statusReplyError{status: test.status, code: test.code, nonceAbsent: true}
						}
						return jsonResponse(r, test.status, `{"error":"`+test.code+`"}`), nil
					}
					return jsonResponse(r, 200, `{"space":"`+testWireSpaceURI+`","policy":`+test.policy+`}`), nil
				default:
					return jsonResponse(r, 200, `{"members":[]}`), nil
				}
			})
			client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, doer)
			if err != nil {
				t.Fatal(err)
			}
			err = client.Open(t.Context())
			step := ""
			var failure *StatusError
			if errors.As(err, &failure) {
				step = failure.Step
			}
			if (err == nil) != test.wantOK || creates != test.creates || step != test.wantStep {
				t.Fatalf("err = %v, creates = %d, step = %q", err, creates, step)
			}
		})
	}
}

// spacesPDS keeps each Space by its address. The first lookups fail as on
// Blacksky, and wait for each other, so all sign-ins create at the same moment.
type spacesPDS struct {
	mu             sync.Mutex
	spaces         map[string]bool
	made, lookups  int
	first          sync.WaitGroup
	members, read  string
	hidesItsMember bool
}

func (p *spacesPDS) Do(_ context.Context, r *http.Request, endpoint string) (*http.Response, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	address := r.URL.Query().Get("space")
	switch endpoint {
	case createSpaceEndpoint:
		var input struct{ SpaceType, SKey string }
		_ = json.NewDecoder(r.Body).Decode(&input)
		address = "at:space/" + testDID + "/" + input.SpaceType + "/" + input.SKey
		if p.spaces[address] {
			return jsonResponse(r, 400, `{"error":"SpaceAlreadyExists"}`), nil
		}
		p.spaces[address] = true
		p.made++
		return jsonResponse(r, 200, `{"space":"`+address+`"}`), nil
	case getSpaceEndpoint:
		if p.lookups > 0 {
			p.lookups--
			p.first.Done()
			p.mu.Unlock()
			p.first.Wait()
			p.mu.Lock()
			return jsonResponse(r, 500, `{"error":"InternalServerError"}`), nil
		}
		if !p.spaces[address] {
			return jsonResponse(r, 400, `{"error":"SpaceNotFound"}`), nil
		}
		return jsonResponse(r, 200, `{"space":"`+address+`","policy":{"$type":"com.atproto.memberspace.policy"`+p.read+`}}`), nil
	default:
		if p.hidesItsMember {
			return jsonResponse(r, 403, `{"error":"Forbidden"}`), nil
		}
		return jsonResponse(r, 200, `{"members":[`+p.members+`]}`), nil
	}
}

func TestManySignInsAtOnceOpenOneSpace(t *testing.T) {
	const signIns = 40
	for _, app := range []struct{ name, spaceType, key string }{
		{"mail", mailbox.MailboxSpaceType, "primary"}, {"calendar", calendar.CanonicalSpaceType, "primary"},
		{"contacts", contacts.SpaceType, "personal"}, {"files", fileauthority.PersonalSpaceType, "private"},
	} {
		address := "at:space/" + testDID + "/" + app.spaceType + "/" + app.key
		for _, test := range []struct {
			name   string
			pds    *spacesPDS
			made   int
			wantOK bool
		}{
			{"new", &spacesPDS{spaces: map[string]bool{}}, 1, true},
			{"existing", &spacesPDS{spaces: map[string]bool{address: true}}, 0, true},
			{"existing for others to read", &spacesPDS{spaces: map[string]bool{address: true}, read: `,"publicRead":true`}, 0, false},
			{"existing with another member", &spacesPDS{spaces: map[string]bool{address: true}, members: `{"did":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"}`}, 0, false},
			{"existing with hidden members", &spacesPDS{spaces: map[string]bool{address: true}, hidesItsMember: true}, 0, false},
		} {
			t.Run(app.name+"/"+test.name, func(t *testing.T) {
				test.pds.lookups = signIns
				test.pds.first.Add(signIns)
				errs := make(chan error, signIns)
				for range signIns {
					go func() {
						client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: app.key, SpaceType: app.spaceType}, test.pds)
						if err == nil {
							err = client.Open(t.Context())
						}
						errs <- err
					}()
				}
				for range signIns {
					if err := <-errs; (err == nil) != test.wantOK {
						t.Error("sign-in: ", err)
					}
				}
				if len(test.pds.spaces) != 1 || !test.pds.spaces[address] || test.pds.made != test.made {
					t.Fatalf("made = %d, Spaces = %v", test.pds.made, test.pds.spaces)
				}
			})
		}
	}
}

func TestLookupWithoutNonceDoesNotCreateASpace(t *testing.T) {
	// The PDS sent this reply before its OAuth check, so it says nothing about the Space.
	if MayBeMissing(&StatusError{Step: "get", Status: 500, NonceMissing: true}) || MayBeMissing(&StatusError{Step: "create", Status: 500}) || MayBeMissing(nil) {
		t.Fatal("an unrelated failure can create a Space")
	}
}

func TestEnsureAcceptsOwnerAsSoleListedMember(t *testing.T) {
	memberPage := 0
	doer := scriptedDoer{handle: func(request *http.Request, endpoint string) *http.Response {
		switch endpoint {
		case createSpaceEndpoint:
			return jsonResponse(request, http.StatusBadRequest, `{"error":"SpaceAlreadyExists"}`)
		case getSpaceEndpoint:
			return jsonResponse(request, http.StatusOK, `{"uri":"`+testWireSpaceURI+`","policy":{"$type":"com.atproto.memberspace.policy"}}`)
		case listMembersEndpoint:
			memberPage++
			if memberPage == 1 {
				if request.URL.Query().Get("cursor") != "" {
					t.Fatalf("first member page had cursor %q", request.URL.Query().Get("cursor"))
				}
				return jsonResponse(request, http.StatusOK, `{"members":[{"did":"`+testDID+`","createdAt":1770000000}],"cursor":"`+testDID+`"}`)
			}
			if request.URL.Query().Get("cursor") != testDID {
				t.Fatalf("continuation cursor = %q", request.URL.Query().Get("cursor"))
			}
			return jsonResponse(request, http.StatusOK, `{"members":[]}`)
		default:
			t.Fatalf("unexpected endpoint %q", endpoint)
			return nil
		}
	}}
	client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Ensure(context.Background()); err != nil {
		t.Fatalf("owner-only membership representation rejected: %v", err)
	}
}

func TestEnsureAcceptsFreshSpaceWhenProviderReservesMemberEnumeration(t *testing.T) {
	doer := scriptedDoer{handle: func(request *http.Request, endpoint string) *http.Response {
		switch endpoint {
		case createSpaceEndpoint:
			return jsonResponse(request, http.StatusOK, `{"uri":"`+testWireSpaceURI+`"}`)
		case getSpaceEndpoint:
			return jsonResponse(request, http.StatusOK, `{"uri":"`+testWireSpaceURI+`","policy":{"$type":"com.atproto.memberspace.policy"}}`)
		case listMembersEndpoint:
			return jsonResponse(request, http.StatusForbidden, `{"error":"InsufficientScope"}`)
		default:
			t.Fatalf("unexpected endpoint %q", endpoint)
			return nil
		}
	}}
	client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.Ensure(context.Background())
	if err != nil {
		t.Fatalf("fresh exact space rejected when member enumeration is provider-reserved: %v", err)
	}
	if !result.Created || result.SpaceURI != testSpaceURI {
		t.Fatalf("result = %#v", result)
	}
}

func TestEnsureRejectsUninspectableExistingSpace(t *testing.T) {
	doer := scriptedDoer{handle: func(request *http.Request, endpoint string) *http.Response {
		switch endpoint {
		case createSpaceEndpoint:
			return jsonResponse(request, http.StatusBadRequest, `{"error":"SpaceAlreadyExists"}`)
		case getSpaceEndpoint:
			return jsonResponse(request, http.StatusOK, `{"uri":"`+testWireSpaceURI+`","policy":{"$type":"com.atproto.memberspace.policy"}}`)
		case listMembersEndpoint:
			return jsonResponse(request, http.StatusForbidden, `{"error":"InsufficientScope"}`)
		default:
			t.Fatalf("unexpected endpoint %q", endpoint)
			return nil
		}
	}}
	client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Ensure(context.Background())
	var failure *StatusError
	if !errors.As(err, &failure) || failure.Step != "list_members" || failure.Status != http.StatusForbidden {
		t.Fatalf("uninspectable pre-existing space was accepted or lost its status: %v", err)
	}
}

func TestEnsureRejectsForeignMemberHiddenAfterOwnerPage(t *testing.T) {
	memberPage := 0
	doer := scriptedDoer{handle: func(request *http.Request, endpoint string) *http.Response {
		switch endpoint {
		case createSpaceEndpoint:
			return jsonResponse(request, http.StatusBadRequest, `{"error":"SpaceAlreadyExists"}`)
		case getSpaceEndpoint:
			return jsonResponse(request, http.StatusOK, `{"uri":"`+testWireSpaceURI+`","policy":{"$type":"com.atproto.memberspace.policy"}}`)
		case listMembersEndpoint:
			memberPage++
			if memberPage == 1 {
				return jsonResponse(request, http.StatusOK, `{"members":[{"did":"`+testDID+`"}],"cursor":"`+testDID+`"}`)
			}
			return jsonResponse(request, http.StatusOK, `{"members":[{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}]}`)
		default:
			t.Fatalf("unexpected endpoint %q", endpoint)
			return nil
		}
	}}
	client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Ensure(context.Background()); err == nil {
		t.Fatal("foreign member on continuation page was accepted")
	}
}

func TestEnsureRejectsConfigurationAndMemberDrift(t *testing.T) {
	tests := []struct {
		name string
		get  string
		list string
	}{
		{name: "wrong uri", get: `{"uri":"at:space/did:plc:rfwhywgeym2ek7ioeyxkvsn6/email.atmos.mailbox/other","policy":{"$type":"com.atproto.memberspace.policy"}}`, list: `{"members":[]}`},
		{name: "ambiguous target", get: `{"uri":"` + testWireSpaceURI + `","space":"` + testWireSpaceURI + `","policy":{"$type":"com.atproto.memberspace.policy"}}`, list: `{"members":[]}`},
		{name: "public policy", get: `{"uri":"` + testWireSpaceURI + `","policy":{"$type":"com.atproto.memberspace.policy","publicRead":true}}`, list: `{"members":[]}`},
		{name: "public write policy", get: `{"uri":"` + testWireSpaceURI + `","policy":{"$type":"com.atproto.memberspace.policy","publicWrite":true}}`, list: `{"members":[]}`},
		{name: "missing policy", get: `{"uri":"` + testWireSpaceURI + `"}`, list: `{"members":[]}`},
		{name: "legacy policy", get: `{"uri":"` + testWireSpaceURI + `","policy":{"$type":"com.atproto.simplespace.defs#memberListPolicy"},"appAccess":{"$type":"com.atproto.simplespace.defs#open"}}`, list: `{"members":[]}`},
		{name: "allow list", get: `{"uri":"` + testWireSpaceURI + `","policy":{"$type":"com.atproto.memberspace.policy","allowedApps":[]}}`, list: `{"members":[]}`},
		{name: "foreign member", get: `{"uri":"` + testWireSpaceURI + `","policy":{"$type":"com.atproto.memberspace.policy"}}`, list: `{"members":[{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}]}`},
		{name: "duplicate owner", get: `{"uri":"` + testWireSpaceURI + `","policy":{"$type":"com.atproto.memberspace.policy"}}`, list: `{"members":[{"did":"` + testDID + `"},{"did":"` + testDID + `"}]}`},
		{name: "duplicate did field", get: `{"uri":"` + testWireSpaceURI + `","policy":{"$type":"com.atproto.memberspace.policy"}}`, list: `{"members":[{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","did":"` + testDID + `"}]}`},
		{name: "missing members", get: `{"uri":"` + testWireSpaceURI + `","policy":{"$type":"com.atproto.memberspace.policy"}}`, list: `{}`},
		{name: "cursor on empty members", get: `{"uri":"` + testWireSpaceURI + `","policy":{"$type":"com.atproto.memberspace.policy"}}`, list: `{"members":[],"cursor":"unexpected"}`},
		{name: "unknown config field", get: `{"uri":"` + testWireSpaceURI + `","policy":{"$type":"com.atproto.memberspace.policy"},"extra":true}`, list: `{"members":[]}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			doer := scriptedDoer{handle: func(request *http.Request, endpoint string) *http.Response {
				switch endpoint {
				case createSpaceEndpoint:
					return jsonResponse(request, http.StatusBadRequest, `{"error":"SpaceAlreadyExists"}`)
				case getSpaceEndpoint:
					return jsonResponse(request, http.StatusOK, test.get)
				case listMembersEndpoint:
					return jsonResponse(request, http.StatusOK, test.list)
				default:
					t.Fatalf("unexpected endpoint %q", endpoint)
					return nil
				}
			}}
			client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.Ensure(context.Background()); err == nil {
				t.Fatal("expected drift rejection")
			}
		})
	}
}

func TestEnsureRejectsUnsafeProviderResponsesWithoutLeakingBody(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "unexpected error", status: http.StatusForbidden, body: `{"error":"Denied","message":"SECRET-UPSTREAM-TEXT"}`},
		{name: "wrong already-exists status", status: http.StatusForbidden, body: `{"error":"SpaceAlreadyExists"}`},
		{name: "bare conflict", status: http.StatusConflict, body: `conflict`},
		{name: "conflict with other code", status: http.StatusConflict, body: `{"error":"InvalidRequest"}`},
		{name: "unknown success field", status: http.StatusOK, body: `{"uri":"` + testWireSpaceURI + `","extra":true}`},
		{name: "ambiguous target", status: http.StatusOK, body: `{"uri":"` + testWireSpaceURI + `","space":"` + testWireSpaceURI + `"}`},
		{name: "pre-November 24 Space URI", status: http.StatusOK, body: `{"space":"` + testSpaceURI + `"}`},
		{name: "oversized", status: http.StatusOK, body: strings.Repeat("x", maxJSONResponseBytes+1)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			doer := scriptedDoer{handle: func(request *http.Request, _ string) *http.Response {
				return jsonResponse(request, test.status, test.body)
			}}
			client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.Ensure(context.Background()); err == nil {
				t.Fatal("expected unsafe response rejection")
			} else if strings.Contains(err.Error(), "SECRET-UPSTREAM-TEXT") || strings.Contains(err.Error(), test.body) {
				t.Fatalf("error leaked provider body: %v", err)
			}
		})
	}
}

type scriptedDoer struct {
	handle    func(*http.Request, string) *http.Response
	endpoints []string
}

func (d *scriptedDoer) Do(_ context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	d.endpoints = append(d.endpoints, endpoint)
	return d.handle(request, endpoint), nil
}

func jsonResponse(request *http.Request, status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status, Header: make(http.Header), Request: request,
		Body: io.NopCloser(strings.NewReader(body)),
	}
}

func TestUnsupportedSpacesResponseIsExplicit(t *testing.T) {
	for _, tc := range []struct {
		name        string
		status      int
		body        string
		unsupported bool
	}{
		{"missing method", 400, `{"error":"UnknownXRPCMethod"}`, true},
		{"unimplemented method", 501, `{"error":"MethodNotImplemented"}`, true},
		{"missing route", 404, `{"error":"UnknownXRPCMethod"}`, true},
		{"outage", 503, `{"error":"UnknownXRPCMethod"}`, false},
		{"proxy not found", 404, `<html>not found</html>`, false},
		{"missing space", 404, `{"error":"SpaceNotFound"}`, false},
		{"missing grant", 403, `{"error":"InsufficientScope"}`, false},
		{"bad input", 400, `{"error":"InvalidRequest"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doer := scriptedDoer{handle: func(r *http.Request, _ string) *http.Response { return jsonResponse(r, tc.status, tc.body) }}
			client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Ensure(t.Context())
			if errors.Is(err, ErrUnsupported) != tc.unsupported {
				t.Fatalf("unsupported=%v err=%v", tc.unsupported, err)
			}
		})
	}
}

func TestProviderFailureKeepsStepAndStatusForDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		step     string
		endpoint string
	}{
		{"create", createSpaceEndpoint},
		{"get", getSpaceEndpoint},
		{"list_members", listMembersEndpoint},
	} {
		t.Run(tc.step, func(t *testing.T) {
			doer := scriptedDoer{handle: func(request *http.Request, endpoint string) *http.Response {
				switch {
				case endpoint == tc.endpoint:
					return jsonResponse(request, http.StatusServiceUnavailable, `{"error":"Unavailable","message":"SECRET-UPSTREAM-TEXT"}`)
				case endpoint == createSpaceEndpoint:
					return jsonResponse(request, http.StatusOK, `{"uri":"`+testWireSpaceURI+`"}`)
				case endpoint == getSpaceEndpoint:
					return jsonResponse(request, http.StatusOK, `{"uri":"`+testWireSpaceURI+`","policy":{"$type":"com.atproto.memberspace.policy"}}`)
				default:
					return jsonResponse(request, http.StatusOK, `{"members":[]}`)
				}
			}}
			client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Ensure(context.Background())
			var failure *StatusError
			if !errors.As(err, &failure) || failure.Step != tc.step || failure.HTTPStatus() != http.StatusServiceUnavailable {
				t.Fatalf("error = %v, want %s step with HTTP 503", err, tc.step)
			}
			if strings.Contains(err.Error(), "SECRET-UPSTREAM-TEXT") {
				t.Fatal("error leaked provider body")
			}
		})
	}
}

type timeoutBody struct{}

func (timeoutBody) Read([]byte) (int, error) { return 0, os.ErrDeadlineExceeded }
func (timeoutBody) Close() error             { return nil }

func TestBodyReadTimeoutStaysATimeout(t *testing.T) {
	doer := scriptedDoer{handle: func(request *http.Request, _ string) *http.Response {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Request: request, Body: timeoutBody{}}
	}}
	client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Ensure(context.Background())
	var network net.Error
	if !errors.As(err, &network) || !network.Timeout() {
		t.Fatalf("body timeout lost its cause: %v", err)
	}
}

func TestProviderFailureKeepsOnlyASafeErrorName(t *testing.T) {
	for _, tc := range []struct{ body, code string }{
		{`{"error":"InvalidRequest","message":"SECRET-UPSTREAM-TEXT"}`, "InvalidRequest"},
		{`{"error":"Http2Error9"}`, "Http2Error9"},
		{`{"error":"` + strings.Repeat("A", 64) + `"}`, strings.Repeat("A", 64)},
		{`{"error":"` + strings.Repeat("A", 65) + `"}`, ""},
		{`{"error":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}`, ""},
		{`{"error":"two words"}`, ""},
		{`{"error":"line\nbreak"}`, ""},
		{`{"error":"escape\u001b[31m"}`, ""},
		{`{"error":"caf\u00e9"}`, ""},
		{`{"error":"a=b"}`, ""},
		{`not json`, ""},
	} {
		doer := scriptedDoer{handle: func(request *http.Request, endpoint string) *http.Response {
			if endpoint == createSpaceEndpoint {
				return jsonResponse(request, http.StatusBadRequest, `{"error":"SpaceAlreadyExists"}`)
			}
			return jsonResponse(request, http.StatusBadRequest, tc.body)
		}}
		client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Ensure(context.Background())
		var failure *StatusError
		if !errors.As(err, &failure) || failure.Step != "get" || failure.Status != http.StatusBadRequest || failure.Code != tc.code {
			t.Fatalf("body %q: error = %#v, want get step with HTTP 400 and code %q", tc.body, err, tc.code)
		}
		if strings.Contains(err.Error(), "SECRET-UPSTREAM-TEXT") {
			t.Fatal("error leaked provider message")
		}
	}
}

func TestProviderFailureKeepsErrorNameAtEveryStep(t *testing.T) {
	for _, tc := range []struct {
		step   string
		status int
	}{{"create", http.StatusBadRequest}, {"list_members", http.StatusBadRequest}, {"list_members", http.StatusForbidden}} {
		var failed *http.Response
		doer := scriptedDoer{handle: func(request *http.Request, endpoint string) *http.Response {
			fail := func() *http.Response {
				failed = jsonResponse(request, tc.status, `{"error":"InvalidRequest"}`)
				failed.Body = &closeRecorder{ReadCloser: failed.Body}
				return failed
			}
			switch {
			case endpoint == createSpaceEndpoint && tc.step == "create":
				return fail()
			case endpoint == createSpaceEndpoint:
				return jsonResponse(request, http.StatusBadRequest, `{"error":"SpaceAlreadyExists"}`)
			case endpoint == getSpaceEndpoint:
				return jsonResponse(request, http.StatusOK, `{"uri":"`+testWireSpaceURI+`","policy":{"$type":"com.atproto.memberspace.policy"}}`)
			default:
				return fail()
			}
		}}
		client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Ensure(context.Background())
		var failure *StatusError
		if !errors.As(err, &failure) || failure.Step != tc.step || failure.Status != tc.status || failure.Code != "InvalidRequest" {
			t.Fatalf("%s %d: error = %#v, want code InvalidRequest", tc.step, tc.status, err)
		}
		if !failed.Body.(*closeRecorder).closed {
			t.Fatalf("%s %d: reply body was not closed", tc.step, tc.status)
		}
	}
}

type closeRecorder struct {
	io.ReadCloser
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return c.ReadCloser.Close()
}

type rejectedReply struct{ cause error }

func (e rejectedReply) Error() string         { return "rejected reply" }
func (e rejectedReply) Unwrap() error         { return e.cause }
func (e rejectedReply) NonceAbsent() bool     { return true }
func (e rejectedReply) HTTPStatus() int       { return http.StatusBadRequest }
func (e rejectedReply) XRPCErrorName() string { return "InvalidRequest" }

type failingDoer struct{ err error }

func (d failingDoer) Do(context.Context, *http.Request, string) (*http.Response, error) {
	return nil, d.err
}

type doerFunc func(*http.Request, string) (*http.Response, error)

func (f doerFunc) Do(_ context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	return f(request, endpoint)
}

type statusReplyError struct {
	status      int
	code        string
	nonceAbsent bool
}

func (e statusReplyError) Error() string         { return "rejected reply" }
func (e statusReplyError) HTTPStatus() int       { return e.status }
func (e statusReplyError) XRPCErrorName() string { return e.code }
func (e statusReplyError) NonceAbsent() bool     { return e.nonceAbsent }

func TestEnsureAcceptsConflictSpaceAlreadyExists(t *testing.T) {
	for _, tc := range []struct {
		name         string
		status       int
		body         string
		nonceMissing bool
		wantOK       bool
	}{
		{name: "409 SpaceAlreadyExists", status: http.StatusConflict, body: `{"error":"SpaceAlreadyExists"}`, wantOK: true},
		{name: "409 SpaceAlreadyExists without nonce", status: http.StatusConflict, nonceMissing: true, wantOK: true},
		{name: "bare 409", status: http.StatusConflict, body: `conflict`},
		{name: "409 other error", status: http.StatusConflict, body: `{"error":"InvalidRequest"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doer := doerFunc(func(r *http.Request, endpoint string) (*http.Response, error) {
				switch endpoint {
				case createSpaceEndpoint:
					if tc.nonceMissing {
						return nil, statusReplyError{status: tc.status, code: "SpaceAlreadyExists", nonceAbsent: true}
					}
					return jsonResponse(r, tc.status, tc.body), nil
				case getSpaceEndpoint:
					return jsonResponse(r, http.StatusOK, `{"uri":"`+testWireSpaceURI+`","policy":{"$type":"com.atproto.memberspace.policy"}}`), nil
				default:
					return jsonResponse(r, http.StatusOK, `{"members":[]}`), nil
				}
			})
			client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, doer)
			if err != nil {
				t.Fatal(err)
			}
			result, err := client.Ensure(t.Context())
			if (err == nil) != tc.wantOK || result.Created {
				t.Fatalf("result = %#v, err = %v, wantOK=%t", result, err, tc.wantOK)
			}
		})
	}
}

func TestRejectedReplyKeepsTheDoerErrorAsItsCause(t *testing.T) {
	cause := errors.New("synthetic doer cause")
	client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, failingDoer{rejectedReply{cause}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Ensure(context.Background())
	var failure *StatusError
	if !errors.As(err, &failure) || failure.Step != "create" || failure.Code != "InvalidRequest" || !errors.Is(err, cause) {
		t.Fatalf("err = %#v, want create step that still wraps the doer error", err)
	}
}
