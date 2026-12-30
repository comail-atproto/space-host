package calendarmembership

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

const owner = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
const participant = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
const space = "at://" + owner + "/space/email.atmos.calendarPrototype/shared"
const wireSpace = "at:space/" + owner + "/email.atmos.calendarPrototype/shared"
const declaration = `{"uri":"` + wireSpace + `","policy":{"$type":"com.atproto.memberspace.policy"}}`

type doerFunc func(context.Context, *http.Request, string) (*http.Response, error)

func (f doerFunc) Do(ctx context.Context, r *http.Request, e string) (*http.Response, error) {
	return f(ctx, r, e)
}
func response(r *http.Request, body string) *http.Response {
	return &http.Response{StatusCode: 200, Request: r, Body: io.NopCloser(strings.NewReader(body))}
}
func config() Config {
	return Config{Origin: "https://pds.example", SpaceURI: space, Epoch: officialspaces.CalendarPinnedEpoch}
}
func TestGrantRemoveVerifyAndRetry(t *testing.T) {
	present, puts, removes := false, 0, 0
	d := doerFunc(func(_ context.Context, r *http.Request, e string) (*http.Response, error) {
		if r.URL.Scheme+"://"+r.URL.Host != "https://pds.example" {
			t.Fatal("foreign provider")
		}
		switch e {
		case "com.atproto.space.getSpace":
			return response(r, strings.Replace(declaration, `"uri"`, `"space"`, 1)), nil
		case "com.atproto.memberspace.listMembers":
			if r.URL.Query().Get("space") != spaceuri.Wire(space) {
				t.Fatal("foreign list")
			}
			if present && r.URL.Query().Get("cursor") == "" {
				return response(r, `{"cursor":"`+participant+`","members":[{"did":"`+participant+`","read":true,"write":true}]}`), nil
			}
			return response(r, `{"members":[]}`), nil
		case "com.atproto.memberspace.putMembers", "com.atproto.memberspace.removeMembers":
			var input map[string]any
			if json.NewDecoder(r.Body).Decode(&input) != nil || input["space"] != spaceuri.Wire(space) || r.Method != "POST" {
				t.Fatal("foreign mutation")
			}
			if strings.HasSuffix(e, "putMembers") {
				members, ok := input["members"].([]any)
				if !ok || len(members) != 1 {
					t.Fatal("wrong members")
				}
				member, ok := members[0].(map[string]any)
				if !ok || member["did"] != participant || member["read"] != true || member["write"] != true {
					t.Fatal("participant cannot read or submit responses")
				}
				present = true
				puts++
			} else {
				dids, ok := input["dids"].([]any)
				if !ok || len(dids) != 1 || dids[0] != participant {
					t.Fatal("wrong dids")
				}
				present = false
				removes++
			}
			return response(r, ""), nil
		default:
			t.Fatal("unexpected endpoint")
			return nil, nil
		}
	})
	c, err := New(config(), d)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := c.Grant(t.Context(), participant); err != nil {
			t.Fatal(err)
		}
	}
	if puts != 1 {
		t.Fatal("grant retry mutated provider")
	}
	members, err := c.Inspect(t.Context())
	if err != nil || len(members) != 1 || members[0].DID != participant {
		t.Fatal("inspection failed")
	}
	for range 2 {
		if err := c.Remove(t.Context(), participant); err != nil {
			t.Fatal(err)
		}
	}
	if removes != 1 {
		t.Fatal("remove retry mutated provider")
	}
	for _, did := range []string{owner, "*", "invalid"} {
		if c.Grant(t.Context(), did) == nil || c.Remove(t.Context(), did) == nil {
			t.Fatal("invalid member accepted")
		}
	}
}
func TestInspectionRejectsDriftAndMalformedPages(t *testing.T) {
	for _, body := range []string{
		`{"members":null}`, `{"Members":[]}`, `{"members":[],"members":[]}`, `{"members":[],"unknown":true}`,
		`{"cursor":"` + participant + `","members":[]}`,
		`{"members":[{"did":"` + participant + `","read":null,"write":true}]}`,
		`{"members":[{"did":"` + participant + `","Read":true,"write":true}]}`,
		`{"members":[{"did":"` + participant + `","read":true,"read":false,"write":true}]}`,
		`{"members":[{"did":"invalid","read":true,"write":true}]}`,
		`{"members":[{"did":"` + participant + `","read":true,"write":true},{"did":"` + participant + `","read":true,"write":true}]}`,
		strings.Repeat(" ", 65537),
	} {
		t.Run(body[:min(len(body), 60)], func(t *testing.T) {
			c, _ := New(config(), doerFunc(func(_ context.Context, r *http.Request, e string) (*http.Response, error) {
				if strings.HasSuffix(e, "getSpace") {
					return response(r, declaration), nil
				}
				return response(r, body), nil
			}))
			if _, err := c.Inspect(t.Context()); err == nil {
				t.Fatal("malformed member list accepted")
			}
		})
	}
	for _, body := range []string{strings.Replace(declaration, "shared", "other", 1), strings.Replace(declaration, "com.atproto.memberspace.policy", "anyone", 1), strings.Replace(declaration, `"uri"`, `"URI"`, 1)} {
		c, _ := New(config(), doerFunc(func(_ context.Context, r *http.Request, _ string) (*http.Response, error) {
			return response(r, body), nil
		}))
		if _, err := c.Inspect(t.Context()); err == nil {
			t.Fatal("declaration drift accepted")
		}
	}
}
func TestMutationRequiresReadBackAndRedactsErrors(t *testing.T) {
	for _, mode := range []string{"unobserved", "lost response", "foreign response", "denied"} {
		t.Run(mode, func(t *testing.T) {
			mutated := false
			c, _ := New(config(), doerFunc(func(_ context.Context, r *http.Request, e string) (*http.Response, error) {
				if strings.HasSuffix(e, "getSpace") {
					return response(r, declaration), nil
				}
				if strings.HasSuffix(e, "listMembers") {
					return response(r, `{"members":[]}`), nil
				}
				mutated = true
				switch mode {
				case "lost response":
					return nil, errors.New("synthetic-private-token")
				case "foreign response":
					clone := r.Clone(t.Context())
					clone.URL.Path = "/xrpc/com.atproto.space.updateSpace"
					return response(clone, ""), nil
				case "denied":
					res := response(r, "synthetic-private-token")
					res.StatusCode = 403
					return res, nil
				}
				return response(r, ""), nil
			}))
			err := c.Grant(t.Context(), participant)
			if !mutated || err == nil || strings.Contains(err.Error(), "synthetic-private-token") {
				t.Fatal("mutation acknowledged without observation or leaked error")
			}
		})
	}
	c, _ := New(config(), doerFunc(func(_ context.Context, r *http.Request, _ string) (*http.Response, error) {
		clone := r.Clone(t.Context())
		clone.URL.Host = "foreign.example"
		return response(clone, declaration), nil
	}))
	if _, err := c.Inspect(t.Context()); !errors.Is(err, repository.ErrTarget) {
		t.Fatal("foreign response accepted")
	}
}
func TestConfigRejectsForeignEpochAndOrigin(t *testing.T) {
	d := doerFunc(func(context.Context, *http.Request, string) (*http.Response, error) {
		t.Fatal("unexpected HTTP")
		return nil, nil
	})
	for _, cfg := range []Config{{Origin: "http://pds.example", SpaceURI: space, Epoch: officialspaces.CalendarPinnedEpoch, AllowHTTP: true}, {Origin: "https://pds.example/path", SpaceURI: space, Epoch: officialspaces.CalendarPinnedEpoch}, {Origin: "https://pds.example", SpaceURI: space, Epoch: "unknown"}, {Origin: "https://pds.example", SpaceURI: strings.Replace(space, "shared", "*", 1), Epoch: officialspaces.CalendarPinnedEpoch}} {
		if _, err := New(cfg, d); err == nil {
			t.Fatal("invalid config accepted")
		}
	}
}

func TestGrantChecksCapacityBeforeMutation(t *testing.T) {
	members := make([]map[string]any, 100)
	for i := range members {
		members[i] = map[string]any{"did": fmt.Sprintf("did:plc:%024d", i), "read": true, "write": true}
	}
	encoded, _ := json.Marshal(map[string]any{"members": members})
	mutations := 0
	c, _ := New(config(), doerFunc(func(_ context.Context, r *http.Request, e string) (*http.Response, error) {
		switch e {
		case "com.atproto.space.getSpace":
			return response(r, declaration), nil
		case prefix + "listMembers":
			return response(r, string(encoded)), nil
		default:
			mutations++
			return response(r, ""), nil
		}
	}))
	if err := c.Grant(t.Context(), participant); err == nil || mutations != 0 {
		t.Fatal("new member added beyond inspection capacity")
	}
}
func TestLostMutationResponseCanRetryByInspection(t *testing.T) {
	present := false
	mutations := 0
	c, _ := New(config(), doerFunc(func(_ context.Context, r *http.Request, e string) (*http.Response, error) {
		switch e {
		case "com.atproto.space.getSpace":
			return response(r, declaration), nil
		case prefix + "listMembers":
			if present {
				return response(r, `{"members":[{"did":"`+participant+`","read":true,"write":true}]}`), nil
			}
			return response(r, `{"members":[]}`), nil
		default:
			present = true
			mutations++
			return nil, errors.New("lost response")
		}
	}))
	if c.Grant(t.Context(), participant) == nil {
		t.Fatal("lost response was acknowledged")
	}
	if c.Grant(t.Context(), participant) != nil || mutations != 1 {
		t.Fatal("retry failed to inspect applied mutation")
	}
}

// Blacksky's PDS (rsky) names the Space twice, repeats the policy for older
// clients and says when a member joined.
func TestInspectionReadsBlackskyForm(t *testing.T) {
	const blacksky = `{"space":"` + wireSpace + `","uri":"` + wireSpace + `","policy":{"$type":"com.atproto.memberspace.policy"},
		"config":{"$type":"com.atproto.simplespace.defs#config","policy":"member-list","appAccess":{"$type":"com.atproto.simplespace.defs#appAccessOpen"}}}`
	for name, test := range map[string]struct {
		declaration string
		want        bool
	}{
		"private":             {blacksky, true},
		"public for some":     {strings.Replace(blacksky, `"member-list"`, `"public"`, 1), false},
		"public for everyone": {strings.Replace(blacksky, `"policy":{`, `"policy":{"publicRead":true,`, 1), false},
		"another Space":       {strings.Replace(blacksky, wireSpace, wireSpace+"x", 1), false},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := New(config(), doerFunc(func(_ context.Context, r *http.Request, e string) (*http.Response, error) {
				if strings.HasSuffix(e, "getSpace") {
					return response(r, test.declaration), nil
				}
				return response(r, `{"members":[{"did":"`+participant+`","read":true,"write":true,"memberRev":"3k","addedAt":"2026-12-30T00:00:00Z"}]}`), nil
			}))
			members, err := c.Inspect(t.Context())
			if (err == nil) != test.want {
				t.Fatal("wrong decision: ", err)
			}
			if test.want && (len(members) != 1 || members[0] != (Member{DID: participant, Read: true, Write: true})) {
				t.Fatal("wrong members: ", members)
			}
		})
	}
}
