package calendarmembership

import (
	"context"
	"errors"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"net/http"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

func TestFilePersonalInspectorPinsTargetAndChecksLiveActorOnlyACL(t *testing.T) {
	uri := "at://" + owner + "/space/email.atmos.filePersonal/private"
	cfg := Config{Origin: "https://pds.example", SpaceURI: uri, Epoch: officialspaces.FilePersonalPinnedEpoch}
	foreign := false
	calls := 0
	d := doerFunc(func(_ context.Context, r *http.Request, endpoint string) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.URL.Query().Get("space") != spaceuri.Wire(uri) {
			t.Fatal("escaped file target")
		}
		if endpoint == "com.atproto.space.getSpace" {
			return response(r, strings.ReplaceAll(declaration, wireSpace, spaceuri.Wire(uri))), nil
		}
		if foreign {
			return response(r, `{"members":[{"did":"`+participant+`","read":false,"write":false}]}`), nil
		}
		return response(r, `{"members":[]}`), nil
	})
	inspector, err := NewFilePersonal(cfg, owner, d)
	if err != nil {
		t.Fatal(err)
	}
	if err = inspector.Verify(t.Context()); err != nil || calls != 2 {
		t.Fatal(err, calls)
	}
	foreign = true
	if err = inspector.Verify(t.Context()); !errors.Is(err, repository.ErrUnauthorized) || calls != 4 {
		t.Fatal("accepted foreign ACL", err, calls)
	}
	if _, err = NewFilePersonal(cfg, participant, d); err == nil {
		t.Fatal("accepted foreign actor")
	}
	cfg.Epoch = officialspaces.CalendarPersonalPinnedEpoch
	if _, err = NewFilePersonal(cfg, owner, d); err == nil {
		t.Fatal("accepted calendar epoch")
	}
	cfg.Epoch = officialspaces.FilePersonalPinnedEpoch
	cfg.SpaceURI = personalSpace
	if _, err = NewFilePersonal(cfg, owner, d); err == nil {
		t.Fatal("accepted calendar space")
	}
}
