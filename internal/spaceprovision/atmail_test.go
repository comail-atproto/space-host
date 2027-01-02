package spaceprovision

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
)

const (
	testAtmailSpaceURI = "at://" + testDID + "/space/network.atmail.mailbox/atmail-key"
	testAtmailWireURI  = "at:space/" + testDID + "/network.atmail.mailbox/atmail-key"
	testAtmailPolicy   = `{"$type":"com.atproto.memberspace.policy","publicRead":false,"publicWrite":true}`
)

func newAtmailTestClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	doer := &scriptedDoer{handle: func(r *http.Request, endpoint string) *http.Response {
		if r.URL.Path != "/xrpc/"+endpoint {
			t.Fatal("request endpoint mismatch")
		}
		response, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}}
	client, err := New(Config{Origin: server.URL, DID: testDID, SpaceKey: "atmail-key", SpaceType: atmail.MailboxSpaceType, AllowHTTP: true}, doer)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestAtmailMailboxEnsureCreatesAndVerifiesExactSpace(t *testing.T) {
	testAtmailMailboxEnsure(t, newAtmailTestClient)
}

func testAtmailMailboxEnsure(t *testing.T, newClient func(*testing.T, http.HandlerFunc) *Client) {
	created, creates := false, 0
	client := newClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/xrpc/" + createSpaceEndpoint:
			creates++
			var input struct {
				SpaceType string          `json:"spaceType"`
				Key       string          `json:"skey"`
				Policy    json.RawMessage `json:"policy"`
			}
			if r.Method != http.MethodPost || r.URL.RawQuery != "" || json.NewDecoder(r.Body).Decode(&input) != nil || input.SpaceType != atmail.MailboxSpaceType || input.Key != "atmail-key" {
				t.Error("incorrect create target")
			}
			var policy map[string]any
			if json.Unmarshal(input.Policy, &policy) != nil || len(policy) != 3 || policy["$type"] != memberListPolicyType || policy["publicRead"] != false || policy["publicWrite"] != true {
				t.Error("incorrect Atmail policy")
			}
			if created {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"SpaceAlreadyExists"}`)
				return
			}
			created = true
			_, _ = io.WriteString(w, `{"space":"`+testAtmailWireURI+`"}`)
		case "/xrpc/" + getSpaceEndpoint:
			if r.Method != http.MethodGet || r.URL.Query().Get("space") != testAtmailWireURI || len(r.URL.Query()) != 1 {
				t.Error("incorrect get target")
			}
			if !created {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"SpaceNotFound"}`)
				return
			}
			_, _ = io.WriteString(w, `{"space":"`+testAtmailWireURI+`","policy":`+testAtmailPolicy+`}`)
		case "/xrpc/" + listMembersEndpoint:
			if r.Method != http.MethodGet || r.URL.Query().Get("space") != testAtmailWireURI || r.URL.Query().Get("limit") != "100" {
				t.Error("incorrect membership target")
			}
			if r.URL.Query().Get("cursor") == "" {
				_, _ = io.WriteString(w, `{"members":[{"did":"`+testDID+`","read":true,"write":true}],"cursor":"owner"}`)
			} else {
				if r.URL.Query().Get("cursor") != "owner" {
					t.Error("incorrect membership cursor")
				}
				_, _ = io.WriteString(w, `{"members":[]}`)
			}
		default:
			t.Error("unexpected request", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	if err := client.Verify(t.Context()); !errors.Is(err, ErrSpaceNotFound) {
		t.Fatalf("missing mailbox: %v", err)
	}
	first, err := client.Ensure(t.Context())
	if err != nil || !first.Created || first.SpaceURI != testAtmailSpaceURI {
		t.Fatalf("first ensure = %#v, %v", first, err)
	}
	second, err := client.Ensure(t.Context())
	if err != nil || second.Created || second.SpaceURI != first.SpaceURI || creates != 2 {
		t.Fatalf("second ensure = %#v, %v", second, err)
	}
	if err := client.Verify(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestAtmailMailboxRejectsReadAccessAndPolicyDrift(t *testing.T) {
	testAtmailMailboxPolicy(t, newAtmailTestClient)
}

func testAtmailMailboxPolicy(t *testing.T, newClient func(*testing.T, http.HandlerFunc) *Client) {
	for _, tc := range []struct {
		name, policy, members string
		forbidden             bool
		allowed               bool
	}{
		{name: "exact policy", policy: testAtmailPolicy, members: `[]`, allowed: true},
		{name: "false defaults omitted", policy: `{"$type":"com.atproto.memberspace.policy","publicWrite":true}`, members: `[]`, allowed: true},
		{name: "public read", policy: `{"$type":"com.atproto.memberspace.policy","publicRead":true,"publicWrite":true}`, members: `[]`},
		{name: "private write", policy: `{"$type":"com.atproto.memberspace.policy","publicWrite":false}`, members: `[]`},
		{name: "missing public write", policy: `{"$type":"com.atproto.memberspace.policy"}`, members: `[]`},
		{name: "wrong policy", policy: `{"$type":"com.atproto.personalspace.policy","publicWrite":true}`, members: `[]`},
		{name: "null read", policy: `{"$type":"com.atproto.memberspace.policy","publicRead":null,"publicWrite":true}`, members: `[]`},
		{name: "duplicate read", policy: `{"$type":"com.atproto.memberspace.policy","publicRead":true,"publicRead":false,"publicWrite":true}`, members: `[]`},
		{name: "unknown policy field", policy: `{"$type":"com.atproto.memberspace.policy","publicWrite":true,"unknown":false}`, members: `[]`},
		{name: "app restriction", policy: `{"$type":"com.atproto.memberspace.policy","publicWrite":true,"allowedApps":[]}`, members: `[]`},
		{name: "foreign reader", policy: testAtmailPolicy, members: `[{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","read":true,"write":true}]`},
		{name: "missing member list", policy: testAtmailPolicy, members: `null`},
		{name: "cannot inspect members", policy: testAtmailPolicy, forbidden: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := newClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/xrpc/" + createSpaceEndpoint:
					_, _ = io.WriteString(w, `{"space":"`+testAtmailWireURI+`"}`)
				case "/xrpc/" + getSpaceEndpoint:
					_, _ = io.WriteString(w, `{"space":"`+testAtmailWireURI+`","policy":`+tc.policy+`}`)
				case "/xrpc/" + listMembersEndpoint:
					if tc.forbidden {
						w.WriteHeader(http.StatusForbidden)
						_, _ = io.WriteString(w, `{"error":"InsufficientScope"}`)
					} else {
						_, _ = io.WriteString(w, `{"members":`+tc.members+`}`)
					}
				default:
					t.Error("unexpected request", r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			})
			if err := client.Verify(t.Context()); (err == nil) != tc.allowed {
				t.Fatalf("Verify = %v, want allowed=%t", err, tc.allowed)
			}
			if _, err := client.Ensure(t.Context()); (err == nil) != tc.allowed {
				t.Fatalf("Ensure = %v, want allowed=%t", err, tc.allowed)
			}
		})
	}
}

func TestAtmailMailboxRejectsSubstitutedResponseTarget(t *testing.T) {
	testAtmailMailboxTarget(t, newAtmailTestClient)
}

func testAtmailMailboxTarget(t *testing.T, newClient func(*testing.T, http.HandlerFunc) *Client) {
	client := newClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"space":"at:space/`+testDID+`/network.atmail.mailbox/other","policy":`+testAtmailPolicy+`}`)
	})
	if err := client.Verify(t.Context()); !errors.Is(err, repository.ErrTarget) {
		t.Fatalf("substituted mailbox: %v", err)
	}
}

func TestAtmailProvisioningWithoutSockets(t *testing.T) {
	t.Run("mailbox", func(t *testing.T) { testAtmailMailboxEnsure(t, newAtmailHandlerClient) })
	t.Run("policy", func(t *testing.T) { testAtmailMailboxPolicy(t, newAtmailHandlerClient) })
	t.Run("target", func(t *testing.T) { testAtmailMailboxTarget(t, newAtmailHandlerClient) })
	t.Run("declaration", func(t *testing.T) { testAtmailDeclaration(t, newAtmailHandlerClient) })
}

func newAtmailHandlerClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	doer := &scriptedDoer{handle: func(r *http.Request, _ string) *http.Response {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, r)
		response := recorder.Result()
		response.Request = r
		return response
	}}
	client, err := New(Config{Origin: "http://127.0.0.1:8000", DID: testDID, SpaceKey: "atmail-key", SpaceType: atmail.MailboxSpaceType, AllowHTTP: true}, doer)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestAtmailDeclarationWritesSelfIdempotently(t *testing.T) {
	testAtmailDeclaration(t, newAtmailTestClient)
}

func testAtmailDeclaration(t *testing.T, newClient func(*testing.T, http.HandlerFunc) *Client) {
	uri := "at://" + testDID + "/network.atmail.declaration/self"
	cid := "bafkreibcgsmioidvboqp3q67cya5bannbghmf3avj7pfux5prjhev2bxdi"
	for _, tc := range []struct {
		name, reply string
		status      int
		allowed     bool
		publicRead  bool
	}{
		{name: "confirmed", status: 200, reply: `{"uri":"` + uri + `","cid":"` + cid + `","validationStatus":"unknown"}`, allowed: true},
		{name: "another key", status: 200, reply: `{"uri":"at://` + testDID + `/network.atmail.declaration/other","cid":"` + cid + `"}`},
		{name: "missing cid", status: 200, reply: `{"uri":"` + uri + `"}`},
		{name: "invalid cid", status: 200, reply: `{"uri":"` + uri + `","cid":"invalid"}`},
		{name: "write refused", status: 403, reply: `{"error":"InsufficientScope"}`},
		{name: "server failure", status: 500, reply: `{"error":"InternalServerError"}`},
		{name: "invalid JSON", status: 200, reply: `{`},
		{name: "unsafe mailbox", publicRead: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writes := 0
			var first string
			client := newClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/xrpc/" + getSpaceEndpoint:
					policy := testAtmailPolicy
					if tc.publicRead {
						policy = `{"$type":"com.atproto.memberspace.policy","publicRead":true,"publicWrite":true}`
					}
					_, _ = io.WriteString(w, `{"space":"`+testAtmailWireURI+`","policy":`+policy+`}`)
				case "/xrpc/" + listMembersEndpoint:
					_, _ = io.WriteString(w, `{"members":[]}`)
				case "/xrpc/com.atproto.repo.putRecord":
					writes++
					body, err := io.ReadAll(r.Body)
					var input struct {
						Repo       string `json:"repo"`
						Collection string `json:"collection"`
						Key        string `json:"rkey"`
						Record     struct {
							Type     string `json:"$type"`
							Versions []int  `json:"versions"`
							Mailbox  string `json:"mailbox"`
						} `json:"record"`
					}
					if err != nil || json.Unmarshal(body, &input) != nil || r.Method != http.MethodPost || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" ||
						input.Repo != testDID || input.Collection != atmail.DeclarationCollection || input.Key != "self" ||
						input.Record.Type != atmail.DeclarationCollection || len(input.Record.Versions) != 1 || input.Record.Versions[0] != 1 || input.Record.Mailbox != testAtmailWireURI {
						t.Error("incorrect declaration request")
					}
					if writes == 1 {
						first = string(body)
					} else if string(body) != first {
						t.Error("repeated declaration changed")
					}
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, tc.reply)
				default:
					t.Error("unexpected declaration request", r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			})
			for attempt := 0; attempt < 2; attempt++ {
				err := client.EnsureAtmailDeclaration(t.Context())
				if (err == nil) != tc.allowed {
					t.Fatalf("declaration: %v, want allowed=%t", err, tc.allowed)
				}
				if tc.status == http.StatusForbidden {
					var failure *StatusError
					if !errors.As(err, &failure) || failure.Step != "put_record" || failure.Status != tc.status || failure.Code != "InsufficientScope" {
						t.Fatalf("lost write failure: %v", err)
					}
				}
			}
			if tc.publicRead && writes != 0 || !tc.publicRead && writes != 2 {
				t.Fatal("incorrect declaration write count")
			}
		})
	}
}

func TestAtmailDeclarationRejectsOtherSpaceTypes(t *testing.T) {
	doer := &scriptedDoer{handle: func(r *http.Request, endpoint string) *http.Response {
		t.Fatal("declaration attempted for another Space type")
		return nil
	}}
	client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary", SpaceType: mailbox.MailboxSpaceType}, doer)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.EnsureAtmailDeclaration(t.Context()); !errors.Is(err, repository.ErrTarget) {
		t.Fatalf("other Space type: %v", err)
	}
}

func TestDisableAtmailMailboxHandles404SpaceNotFoundOnlyWithCode(t *testing.T) {
	for _, tc := range []struct {
		name         string
		status       int
		body         string
		nonceMissing bool
		wantErr      bool
	}{
		{name: "400 SpaceNotFound", status: http.StatusBadRequest, body: `{"error":"SpaceNotFound"}`},
		{name: "404 SpaceNotFound", status: http.StatusNotFound, body: `{"error":"SpaceNotFound"}`},
		{name: "404 SpaceNotFound without nonce", status: http.StatusNotFound, nonceMissing: true},
		{name: "bare 404", status: http.StatusNotFound, body: `not found`, wantErr: true},
		{name: "404 UnknownXRPCMethod", status: http.StatusNotFound, body: `{"error":"UnknownXRPCMethod"}`, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deleted := false
			doer := doerFunc(func(r *http.Request, endpoint string) (*http.Response, error) {
				switch endpoint {
				case updateSpaceEndpoint:
					if tc.nonceMissing {
						return nil, statusReplyError{status: tc.status, code: "SpaceNotFound", nonceAbsent: true}
					}
					return jsonResponse(r, tc.status, tc.body), nil
				case deleteRecordEndpoint:
					deleted = true
					return jsonResponse(r, http.StatusOK, `{}`), nil
				default:
					t.Fatalf("unexpected endpoint %q", endpoint)
					return nil, nil
				}
			})
			client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "atmail-key", SpaceType: atmail.MailboxSpaceType}, doer)
			if err != nil {
				t.Fatal(err)
			}
			err = client.DisableAtmailMailbox(t.Context())
			if (err != nil) != tc.wantErr || deleted == tc.wantErr {
				t.Fatalf("err = %v, deleted = %t, wantErr=%t", err, deleted, tc.wantErr)
			}
		})
	}
}
