package atmospheremail

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

const ben = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"

type hosts string

func (h hosts) ResolveRepoSource(context.Context, syntax.DID, bool) (string, atcrypto.PublicKey, error) {
	if h == "" {
		return "", nil, errors.New("no such account")
	}
	return string(h), nil, nil
}

func TestFindReadsWhereAnAccountTakesMail(t *testing.T) {
	space := spaceuri.Wire(incoming.SpaceURI(ben))
	record := func(value string) string {
		return `{"uri":"at://` + ben + `/email.atmos.declaration/self","cid":"x","value":` + value + `}`
	}
	declared := func(mailbox string) string {
		return record(`{"$type":"email.atmos.declaration","createdAt":"2026-12-30T01:00:00Z","mailbox":"` + mailbox + `"}`)
	}
	another := errors.New("any other error")
	for name, test := range map[string]struct {
		status int
		body   string
		want   error
	}{
		"takes mail":              {200, declared(space), nil},
		"another key":             {200, declared(strings.Replace(space, "primary", "work", 1)), nil},
		"only found by handle":    {200, record(`{"$type":"email.atmos.declaration","createdAt":"2026-12-30T01:00:00Z"}`), ErrNoMailbox},
		"no record":               {400, `{"error":"RecordNotFound"}`, ErrNoMailbox},
		"someone else's mailbox":  {200, declared(strings.Replace(space, ben, "did:plc:cccccccccccccccccccccccc", 1)), ErrNoMailbox},
		"their private mailbox":   {200, declared(strings.Replace(space, "incoming", "mailbox", 1)), ErrNoMailbox},
		"not a Space":             {200, declared("https://example.com"), ErrNoMailbox},
		"answer for someone else": {200, strings.Replace(declared(space), "at://"+ben, "at://did:plc:cccccccccccccccccccccccc", 1), another},
		"host is down":            {502, `{}`, another},
		"account is gone":         {400, `{"error":"RepoNotFound"}`, another},
		"not JSON":                {200, `<html>`, another},
		"too long":                {200, declared(space) + strings.Repeat(" ", maxPublicRecord), another},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/xrpc/com.atproto.repo.getRecord" || r.URL.RawQuery != "collection=email.atmos.declaration&repo="+strings.ReplaceAll(ben, ":", "%3A")+"&rkey=self" || r.Header.Get("Authorization") != "" {
					t.Error(r.URL)
				}
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			finder := Finder{Hosts: hosts(server.URL), Client: func(origin string) (*http.Client, string, error) { return server.Client(), origin, nil }}
			found, err := finder.Find(t.Context(), ben)
			switch {
			case test.want == nil:
				if err != nil || !strings.HasPrefix(found, "at://"+ben+"/space/email.atmos.incoming/") {
					t.Fatal(found, err)
				}
			case test.want == another:
				if err == nil || errors.Is(err, ErrNoMailbox) || found != "" {
					t.Fatal("a problem reads as an account without mail", found, err)
				}
			case !errors.Is(err, test.want) || found != "":
				t.Fatal(found, err)
			}
		})
	}
	if _, err := (Finder{Hosts: hosts("")}).Find(t.Context(), ben); err == nil || errors.Is(err, ErrNoMailbox) {
		t.Fatal(err)
	}
	if _, err := (Finder{}).Find(t.Context(), "ben.example"); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}
