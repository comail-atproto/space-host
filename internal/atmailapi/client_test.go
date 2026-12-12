package atmailapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

type fakeResolver struct{}

func (fakeResolver) ResolveRepoSource(context.Context, syntax.DID, bool) (string, atcrypto.PublicKey, error) {
	return "https://pds.example", nil, nil
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type writerFunc func(context.Context, *http.Request, string) (*http.Response, error)

func (f writerFunc) Do(ctx context.Context, r *http.Request, endpoint string) (*http.Response, error) {
	return f(ctx, r, endpoint)
}
func reply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}
}
func TestDeclarationMappingAndBounds(t *testing.T) {
	mailbox := spaceuri.Wire("at://" + recipient + "/space/network.atmail.mailbox/key")
	base := `{"uri":"at://` + recipient + `/network.atmail.declaration/self","cid":"bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku","value":{"$type":"network.atmail.declaration","versions":[1],"mailbox":"` + mailbox + `"}}`
	for _, test := range []struct {
		name, body string
		status     int
		want       error
	}{
		{"valid", base, 200, nil}, {"absent", `{"error":"RecordNotFound"}`, 400, ErrNoDeclaration}, {"bare 404", `{}`, 404, ErrUnavailable}, {"unavailable", `{}`, 503, ErrUnavailable}, {"unsupported", strings.Replace(base, `[1]`, `[2]`, 1), 200, ErrUnsupported}, {"foreign mailbox", strings.Replace(base, mailbox, strings.Replace(mailbox, recipient, actor, 1), 1), 200, ErrUnavailable}, {"duplicate versions", strings.Replace(base, `[1]`, `[1,1]`, 1), 200, ErrUnavailable}, {"bad limits", strings.Replace(base, `"versions":[1]`, `"versions":[1],"limits":{"maxDeliveryBytes":0}`, 1), 200, ErrUnavailable}, {"oversized", strings.Repeat("x", 64*1024+1), 200, ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := Client{resolver: fakeResolver{}, client: func(string) (*http.Client, string, error) {
				return &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					if r.Header.Get("Authorization") != "" || r.URL.Query().Get("repo") != recipient {
						t.Fatal("bad public lookup")
					}
					return reply(test.status, test.body), nil
				})}, "https://pds.example", nil
			}}
			_, err := c.Discover(t.Context(), recipient)
			if !errors.Is(err, test.want) {
				t.Fatalf("%v, want %v", err, test.want)
			}
		})
	}
}
func TestPublisherBindsSenderAndChecksReceipt(t *testing.T) {
	prep, err := prepare(actor, sendRequest{Recipients: []string{recipient}, Subject: stringPointer("hi"), Markdown: stringPointer("text"), CreatedAt: mustTime(t), IdempotencyKey: "test"})
	if err != nil {
		t.Fatal(err)
	}
	record := prep.record
	space := "at://" + recipient + "/space/network.atmail.mailbox/key"
	value, err := atdata.UnmarshalJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	cid, _, _ := atmail.CID(value)
	uri := spaceuri.Wire(space) + "/" + actor + "/network.atmail.delivery/key"
	c := Client{origin: "https://sender.example", actor: actor}
	calls := 0
	c.writer = writerFunc(func(_ context.Context, r *http.Request, endpoint string) (*http.Response, error) {
		calls++
		var in map[string]json.RawMessage
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			t.Fatal("body")
		}
		if string(in["repo"]) != `"`+actor+`"` || string(in["space"]) != `"`+spaceuri.Wire(space)+`"` || endpoint != "com.atproto.space.createRecord" {
			t.Fatal("wrong writer target")
		}
		return reply(200, `{"uri":"`+uri+`","cid":"`+cid.String()+`"}`), nil
	})
	for i := 0; i < 2; i++ {
		if _, err := c.Publish(t.Context(), space, "key", record); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 {
		t.Fatal(calls)
	}
	c.writer = writerFunc(func(context.Context, *http.Request, string) (*http.Response, error) {
		return reply(200, `{"uri":"wrong","cid":"`+cid.String()+`"}`), nil
	})
	if _, err := c.Publish(t.Context(), space, "key", record); err == nil {
		t.Fatal("accepted wrong receipt")
	}
	c.writer = writerFunc(func(context.Context, *http.Request, string) (*http.Response, error) {
		return reply(400, `{"error":"RecordAlreadyExists"}`), nil
	})
	if _, err := c.Publish(t.Context(), space, "key", record); err == nil {
		t.Fatal("collision reported as confirmed publication")
	}
}

func mustTime(t *testing.T) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339, "2026-12-09T12:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func stringPointer(value string) *string { return &value }

type publicDNS struct{}

func (publicDNS) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IPAddr{{IP: ip}}, nil
	}
	return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
}
func TestClientKeepsPinnedTransportChecks(t *testing.T) {
	writer := writerFunc(func(context.Context, *http.Request, string) (*http.Response, error) {
		t.Fatal("unexpected write")
		return nil, nil
	})
	client, err := NewClient("https://pds.example", actor, fakeResolver{}, publicDNS{}, false, writer)
	if err != nil {
		t.Fatal(err)
	}
	public, _, err := client.client("https://recipient.example")
	if err != nil {
		t.Fatal(err)
	}
	if err := public.CheckRedirect(&http.Request{}, nil); err == nil {
		t.Fatal("redirects allowed")
	}
	for _, origin := range []string{"http://127.0.0.1:49152", "https://127.0.0.1", "https://10.0.0.1", "https://pds.example/path"} {
		if _, err := NewClient(origin, actor, fakeResolver{}, publicDNS{}, false, writer); err == nil {
			t.Fatal("accepted unsafe origin", origin)
		}
	}
}
