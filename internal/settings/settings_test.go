package settings

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const actor = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

// pds keeps one record and answers as the reference PDS does.
type pds struct {
	space   bool
	record  json.RawMessage
	version int
	policy  string
	refuse  string
	status  int
	// blacksky fails a lookup of a missing Space.
	blacksky bool
	calls    []string
}

func (p *pds) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	endpoint := strings.TrimPrefix(r.URL.Path, "/xrpc/com.atproto.space.")
	p.calls = append(p.calls, endpoint)
	fail := func(status int, code string) {
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"error":%q}`, code)
	}
	if p.refuse != "" {
		fail(p.status, p.refuse)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var input struct{ Record json.RawMessage }
	_ = json.Unmarshal(body, &input)
	switch {
	case endpoint == "createSpace":
		p.space = true
	case !p.space && p.blacksky && endpoint == "getSpace":
		fail(http.StatusInternalServerError, "InternalServerError")
		return
	case !p.space:
		fail(http.StatusBadRequest, "SpaceNotFound")
		return
	case endpoint == "getSpace":
		_, _ = fmt.Fprintf(w, `{"space":"at:space/did/type/self","policy":{%s}}`, cmp.Or(p.policy, `"$type":"com.atproto.personalspace.policy"`))
		return
	case endpoint == "putRecord":
		p.record = input.Record
		p.version++
	case endpoint == "deleteRecord":
		p.record = nil
	case endpoint == "getRecord" && p.record == nil:
		fail(http.StatusBadRequest, "RecordNotFound")
		return
	}
	_, _ = fmt.Fprintf(w, `{"cid":"v%d","value":%s}`, p.version, strings.TrimSpace(string(p.record)+strings.Repeat("{}", map[bool]int{true: 1}[p.record == nil])))
}

type direct struct{}

func (direct) Do(_ context.Context, r *http.Request, _ string) (*http.Response, error) {
	return http.DefaultClient.Do(r)
}

func TestSettingsAreCreatedReplacedAndDeleted(t *testing.T) {
	host := new(pds)
	server := httptest.NewServer(host)
	defer server.Close()
	store, ctx := Store{DID: actor, Origin: server.URL}, t.Context()
	if _, err := store.Read(ctx, direct{}); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := store.Save(ctx, direct{}, `{"theme":"dark"}`, "v9"); !errors.Is(err, ErrConflict) || host.space {
		t.Fatal("saved over an unknown version", err)
	}
	first, err := store.Save(ctx, direct{}, `{"theme":"dark"}`, "")
	if err != nil || first != "v1" {
		t.Fatal(first, err)
	}
	if got, err := store.Read(ctx, direct{}); err != nil || got != (Document{`{"theme":"dark"}`, "v1"}) {
		t.Fatal(got, err)
	}
	for _, stale := range []string{"", "v0"} {
		if _, err := store.Save(ctx, direct{}, `{}`, stale); !errors.Is(err, ErrConflict) {
			t.Fatal("replaced newer settings", err)
		}
	}
	if second, err := store.Save(ctx, direct{}, `{"theme":"light"}`, first); err != nil || second != "v2" {
		t.Fatal(second, err)
	}
	for range 2 {
		if err := store.Delete(ctx, direct{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Read(ctx, direct{}); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestSettingsAreCreatedWhenALookupFails(t *testing.T) {
	host := &pds{blacksky: true}
	server := httptest.NewServer(host)
	defer server.Close()
	if _, err := (Store{DID: actor, Origin: server.URL}).Save(t.Context(), direct{}, `{}`, ""); err != nil || host.record == nil {
		t.Fatal(err, host.calls)
	}
}

func TestSettingsReportWhatWentWrong(t *testing.T) {
	host := &pds{space: true}
	server := httptest.NewServer(host)
	defer server.Close()
	store, ctx := Store{DID: actor, Origin: server.URL}, t.Context()
	for value, want := range map[string]error{`[]`: ErrInvalid, `{`: ErrInvalid, ``: ErrInvalid, `{"a":"` + strings.Repeat("x", maxRequestBytes) + `"}`: ErrTooLarge} {
		if _, err := store.Save(ctx, direct{}, value, ""); !errors.Is(err, want) || len(host.calls) != 0 {
			t.Fatal(want, err)
		}
	}
	for _, reply := range []struct {
		status int
		code   string
		want   error
	}{{403, "ScopeMissingError", ErrNotConnected}, {401, "InvalidToken", ErrNotConnected}, {502, "UpstreamFailure", ErrUnavailable}, {400, "UnsupportedPolicy", ErrUnavailable}} {
		host.status, host.refuse = reply.status, reply.code
		if _, err := store.Read(ctx, direct{}); !errors.Is(err, reply.want) {
			t.Fatal(reply.code, err)
		}
		if err := store.Delete(ctx, direct{}); !errors.Is(err, reply.want) {
			t.Fatal(reply.code, err)
		}
	}
	host.refuse, host.record = "", json.RawMessage(`{"json":"not an object"}`)
	if _, err := store.Read(ctx, direct{}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("read a damaged record", err)
	}
}

func TestSettingsNeverGoIntoASpaceThatOthersCanRead(t *testing.T) {
	for _, policy := range []string{`"$type":"com.atproto.memberspace.policy"`, `"$type":"com.atproto.personalspace.policy","publicRead":true`, `"publicRead":true`} {
		for _, exists := range []bool{true, false} {
			host := &pds{space: exists, policy: policy}
			server := httptest.NewServer(host)
			if _, err := (Store{DID: actor, Origin: server.URL}).Save(t.Context(), direct{}, `{}`, ""); !errors.Is(err, ErrUnavailable) || host.record != nil {
				t.Fatal(policy, err)
			}
			server.Close()
		}
	}
}
