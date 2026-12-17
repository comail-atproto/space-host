package spaceproof

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/spaceuri"
)

const (
	testDID      = "did:plc:rfwhywgeym2ek7ioeyxkvsn6"
	testSpaceURI = "at://did:plc:rfwhywgeym2ek7ioeyxkvsn6/space/email.atmos.mailbox/primary"
)

func TestProveReadUsesExactMetadataOnlyCredentialRequest(t *testing.T) {
	doer := scriptedDoer{handle: func(request *http.Request, endpoint string) *http.Response {
		query := request.URL.Query()
		if endpoint != listRecordsEndpoint || request.Method != http.MethodGet ||
			request.URL.Path != "/xrpc/"+listRecordsEndpoint || query.Get("space") != spaceuri.Wire(testSpaceURI) ||
			query.Get("repo") != testDID || query.Get("collection") != "email.atmos.message" ||
			query.Get("limit") != "1" || query.Get("excludeValues") != "true" || len(query) != 5 {
			t.Fatalf("request = %s %s endpoint=%q", request.Method, request.URL.String(), endpoint)
		}
		return jsonResponse(request, http.StatusOK, `{"records":[]}`)
	}}
	client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.ProveRead(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.RepoState != RepoReady || result.RecordMetadataPresent {
		t.Fatalf("result = %#v", result)
	}
}

func TestProveReadValidatesOneMetadataRecordWithoutReturningItsIdentifiers(t *testing.T) {
	suffix := "/" + testDID + "/email.atmos.message/one"
	for name, cursor := range map[string]string{
		"November 24":    spaceuri.Wire(testSpaceURI) + suffix,
		"legacy":         testSpaceURI + suffix,
		"rsky next page": "email.atmos.message/one",
		"rsky last page": "",
	} {
		t.Run(name, func(t *testing.T) {
			doer := scriptedDoer{handle: func(request *http.Request, _ string) *http.Response {
				field := ""
				if cursor != "" {
					field = `"cursor":"` + cursor + `",`
				}
				return jsonResponse(request, http.StatusOK, `{`+field+`"records":[{"collection":"email.atmos.message","rkey":"one","cid":"bafyreid3uyzt4jcdm5b5x7czizehgqbxp4pmztqv55c4n3z7s2xmq2lm2e"}]}`)
			}}
			client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
			if err != nil {
				t.Fatal(err)
			}
			result, err := client.ProveRead(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if result.RepoState != RepoReady || !result.RecordMetadataPresent {
				t.Fatalf("result = %#v", result)
			}
		})
	}
}

func TestProveReadRequiresAnEmptyWriterListBeforeFirstCommit(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		body   string
		ready  bool
	}{
		{"unwritten", 200, `{"repos":[]}`, true},
		{"writer", 200, `{"repos":[{"repo":"did:plc:other"}]}`, false},
		{"removed writer", 200, `{"repos":[{"$type":"com.atproto.space.defs#repoRemoved"}]}`, false},
		{"more pages", 200, `{"repos":[],"cursor":"next"}`, false},
		{"missing list", 200, `{}`, false},
		{"null list", 200, `{"repos":null}`, false},
		{"duplicate list", 200, `{"repos":[{}],"repos":[]}`, false},
		{"missing space", 400, `{"error":"SpaceNotFound"}`, false},
		{"denied", 403, `{"repos":[]}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			doer := scriptedDoer{handle: func(request *http.Request, endpoint string) *http.Response {
				calls++
				if calls == 1 && endpoint == listRecordsEndpoint {
					return jsonResponse(request, 400, `{"error":"RepoNotFound","message":"synthetic"}`)
				}
				query := request.URL.Query()
				if calls != 2 || endpoint != "com.atproto.space.listWriters" || request.Method != http.MethodGet ||
					request.URL.Path != "/xrpc/"+endpoint || request.URL.Host != "spaces.example" ||
					query.Get("space") != spaceuri.Wire(testSpaceURI) || query.Get("limit") != "1" || len(query) != 2 {
					t.Fatalf("unexpected request %s %s", request.Method, request.URL)
				}
				return jsonResponse(request, test.status, test.body)
			}}
			client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
			if err != nil {
				t.Fatal(err)
			}
			result, err := client.ProveRead(t.Context())
			if calls != 2 || (err == nil) != test.ready || (result.RepoState == RepoReady) != test.ready || result.RecordMetadataPresent {
				t.Fatalf("calls=%d result=%+v err=%v", calls, result, err)
			}
		})
	}
}

func TestProveReadRejectsUntrustedResponsesWithoutLeakingBody(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "missing Space", status: http.StatusBadRequest, body: `{"error":"SpaceNotFound"}`},
		{name: "ambiguous error", status: http.StatusBadRequest, body: `{"error":"SpaceNotFound","error":"RepoNotFound"}`},
		{name: "wrong RepoNotFound status", status: http.StatusNotFound, body: `{"error":"RepoNotFound"}`},
		{name: "unauthorized", status: http.StatusUnauthorized, body: `{"error":"AuthMissing"}`},
		{name: "missing records", status: http.StatusOK, body: `{}`},
		{name: "unknown top-level field", status: http.StatusOK, body: `{"records":[],"extra":true}`},
		{name: "value unexpectedly included", status: http.StatusOK, body: `{"records":[{"collection":"email.atmos.message","rkey":"one","cid":"bafyreid3uyzt4jcdm5b5x7czizehgqbxp4pmztqv55c4n3z7s2xmq2lm2e","value":{"secret":"DO-NOT-LEAK"}}]}`},
		{name: "invalid collection", status: http.StatusOK, body: `{"records":[{"collection":"not valid","rkey":"one","cid":"bafyreid3uyzt4jcdm5b5x7czizehgqbxp4pmztqv55c4n3z7s2xmq2lm2e"}]}`},
		{name: "wrong collection", status: http.StatusOK, body: `{"records":[{"collection":"email.atmos.folderOperation","rkey":"one","cid":"bafyreid3uyzt4jcdm5b5x7czizehgqbxp4pmztqv55c4n3z7s2xmq2lm2e"}]}`},
		{name: "invalid rkey", status: http.StatusOK, body: `{"records":[{"collection":"email.atmos.message","rkey":"bad/key","cid":"bafyreid3uyzt4jcdm5b5x7czizehgqbxp4pmztqv55c4n3z7s2xmq2lm2e"}]}`},
		{name: "invalid cid", status: http.StatusOK, body: `{"records":[{"collection":"email.atmos.message","rkey":"one","cid":"not-a-cid"}]}`},
		{name: "cursor names a different record", status: http.StatusOK, body: `{"cursor":"at:space/` + testDID + `/email.atmos.mailbox/primary/` + testDID + `/email.atmos.message/other","records":[{"collection":"email.atmos.message","rkey":"one","cid":"bafyreid3uyzt4jcdm5b5x7czizehgqbxp4pmztqv55c4n3z7s2xmq2lm2e"}]}`},
		{name: "short cursor names a different record", status: http.StatusOK, body: `{"cursor":"email.atmos.message/other","records":[{"collection":"email.atmos.message","rkey":"one","cid":"bafyreid3uyzt4jcdm5b5x7czizehgqbxp4pmztqv55c4n3z7s2xmq2lm2e"}]}`},
		{name: "trailing JSON", status: http.StatusOK, body: `{"records":[]} {}`},
		{name: "too many records", status: http.StatusOK, body: `{"records":[{"collection":"email.atmos.message","rkey":"one","cid":"bafyreid3uyzt4jcdm5b5x7czizehgqbxp4pmztqv55c4n3z7s2xmq2lm2e"},{"collection":"email.atmos.message","rkey":"two","cid":"bafyreid3uyzt4jcdm5b5x7czizehgqbxp4pmztqv55c4n3z7s2xmq2lm2e"}]}`},
		{name: "oversized", status: http.StatusOK, body: strings.Repeat("x", maxResponseBytes+1)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			doer := scriptedDoer{handle: func(request *http.Request, endpoint string) *http.Response {
				if endpoint != listRecordsEndpoint {
					t.Fatalf("unexpected fallback to %s", endpoint)
				}
				return jsonResponse(request, test.status, test.body)
			}}
			client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.ProveRead(context.Background()); err == nil {
				t.Fatal("expected response rejection")
			} else if strings.Contains(err.Error(), "DO-NOT-LEAK") || strings.Contains(err.Error(), test.body) {
				t.Fatalf("error leaked response body: %v", err)
			}
		})
	}
}

type scriptedDoer struct {
	handle func(*http.Request, string) *http.Response
}

func (d *scriptedDoer) Do(_ context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	return d.handle(request, endpoint), nil
}

func jsonResponse(request *http.Request, status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status, Header: make(http.Header), Request: request,
		Body: io.NopCloser(strings.NewReader(body)),
	}
}
