package authorityv3

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

func TestMultiplexerRoutesOnlyAnExactConfiguredTarget(t *testing.T) {
	first := testTarget()
	second := first
	second.RepoDID = "did:plc:ewvi7nxzyoun6zhxrhs64oiz"
	second.SpaceURI = "at://" + second.RepoDID + "/space/email.atmos.mailbox/primary"
	firstEngine := &fakeEngine{capabilities: fullCapabilities(first)}
	secondEngine := &fakeEngine{capabilities: fullCapabilities(second)}
	mux, err := NewMultiplexer("authority-secret", []Binding{
		{Target: first, Engine: firstEngine},
		{Target: second, Engine: secondEngine},
	})
	if err != nil {
		t.Fatal(err)
	}

	response := performRequest(t, mux, "/v3/capabilities", capabilityRequest{
		Version: ProtocolVersion,
		Target:  second,
	}, "authority-secret")
	if response.Code != http.StatusOK || firstEngine.capabilityCalls != 0 || secondEngine.capabilityCalls != 1 {
		t.Fatalf("status=%d first=%d second=%d body=%s", response.Code, firstEngine.capabilityCalls, secondEngine.capabilityCalls, response.Body.String())
	}

	unknown := second
	unknown.SpaceURI = "at://" + second.RepoDID + "/space/email.atmos.mailbox/other"
	rejected := performRequest(t, mux, "/v3/capabilities", capabilityRequest{
		Version: ProtocolVersion,
		Target:  unknown,
	}, "authority-secret")
	if rejected.Code != http.StatusBadRequest || secondEngine.capabilityCalls != 1 {
		t.Fatalf("unknown target status=%d calls=%d body=%s", rejected.Code, secondEngine.capabilityCalls, rejected.Body.String())
	}
}

func TestMultiplexerAuthenticatesBeforeReadingAndPreservesStrictHandlerValidation(t *testing.T) {
	target := testTarget()
	engine := &fakeEngine{capabilities: fullCapabilities(target)}
	mux, err := NewMultiplexer("authority-secret", []Binding{{Target: target, Engine: engine}})
	if err != nil {
		t.Fatal(err)
	}

	unread := &panicReader{}
	request := httptest.NewRequest(http.MethodPost, "/v3/capabilities", unread)
	request.Header.Set("Authorization", "Bearer wrong")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || unread.read {
		t.Fatalf("unauthorized status=%d body_read=%t", response.Code, unread.read)
	}

	body, err := json.Marshal(capabilityRequest{Version: ProtocolVersion, Target: target})
	if err != nil {
		t.Fatal(err)
	}
	body = append(body[:len(body)-1], []byte(`,"unexpected":true}`)...)
	strict := performRawRequest(t, mux, "/v3/capabilities", body, "authority-secret")
	if strict.Code != http.StatusBadRequest || engine.capabilityCalls != 0 {
		t.Fatalf("strict status=%d calls=%d body=%s", strict.Code, engine.capabilityCalls, strict.Body.String())
	}
}

func TestMultiplexerRejectsDuplicateOrUnusableBindings(t *testing.T) {
	target := testTarget()
	engine := &fakeEngine{capabilities: fullCapabilities(target)}
	for name, bindings := range map[string][]Binding{
		"duplicate":  {{Target: target, Engine: engine}, {Target: target, Engine: engine}},
		"nil engine": {{Target: target}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewMultiplexer("authority-secret", bindings); err == nil {
				t.Fatal("invalid multiplexer bindings were accepted")
			}
		})
	}
}

func TestMultiplexerAddsExactBindingConcurrentlyAndIdempotently(t *testing.T) {
	target := testTarget()
	engine := &fakeEngine{capabilities: fullCapabilities(target)}
	mux, err := NewMultiplexer("authority-secret", nil)
	if err != nil {
		t.Fatal(err)
	}
	var added atomic.Int32
	var wait sync.WaitGroup
	for index := 0; index < 32; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			wasAdded, addErr := mux.AddBinding(Binding{Target: target, Engine: engine})
			if addErr != nil {
				t.Errorf("add binding: %v", addErr)
				return
			}
			if wasAdded {
				added.Add(1)
			}
		}()
	}
	wait.Wait()
	if added.Load() != 1 {
		t.Fatalf("successful binding installations = %d", added.Load())
	}
	response := performRequest(t, mux, "/v3/capabilities", capabilityRequest{
		Version: ProtocolVersion, Target: target,
	}, "authority-secret")
	if response.Code != http.StatusOK || engine.capabilityCalls != 1 {
		t.Fatalf("status=%d calls=%d body=%s", response.Code, engine.capabilityCalls, response.Body.String())
	}
}

type panicReader struct{ read bool }

func (r *panicReader) Read([]byte) (int, error) {
	r.read = true
	panic("unauthorized request body was read")
}

func (*panicReader) Close() error { return nil }

func TestMultiplexerRejectsTwoTargetsForOneRepository(t *testing.T) {
	first := testTarget()
	second := first
	second.ProviderID += "-other"
	mux, err := NewMultiplexer("authority-secret", []Binding{{Target: first, Engine: &fakeEngine{capabilities: fullCapabilities(first)}}})
	if err != nil {
		t.Fatal(err)
	}
	if added, err := mux.AddBinding(Binding{Target: second, Engine: &fakeEngine{capabilities: fullCapabilities(second)}}); err == nil || added {
		t.Fatal("accepted a second writer for the same space and member repository")
	}
}

func TestMultiplexerSupportsTwelveThousandAccounts(t *testing.T) {
	mux, err := NewMultiplexer("authority-secret", nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12000; i++ {
		target := testTarget()
		target.RepoDID = fmt.Sprintf("did:web:synthetic-%05d.example.test", i)
		target.SpaceURI = "at://" + target.RepoDID + "/space/email.atmos.mailbox/primary"
		if _, err = mux.AddBinding(Binding{Target: target, Engine: &fakeEngine{capabilities: fullCapabilities(target)}}); err != nil {
			t.Fatalf("account %d: %v", i, err)
		}
	}
	target := testTarget()
	target.RepoDID = "did:web:overflow.example.test"
	target.SpaceURI = "at://" + target.RepoDID + "/space/email.atmos.mailbox/primary"
	if _, err = mux.AddBinding(Binding{Target: target, Engine: &fakeEngine{}}); err == nil {
		t.Fatal("binding overflow accepted")
	}
}

type fakeSyncSource struct{ SyncSource }

func TestMultiplexerSyncSourceFollowsAMailboxMove(t *testing.T) {
	old := testTarget()
	old.AuthorityCertificateSHA256 = ""
	before, after := &fakeSyncSource{}, &fakeSyncSource{}
	mux, err := NewMultiplexer("authority-secret", []Binding{{Target: old, Engine: &fakeEngine{}, Sync: before}})
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := mux.SyncSource(old.SpaceURI); !ok || got != before || len(mux.SyncSources()) != 1 {
		t.Fatalf("source=%v found=%t", got, ok)
	}
	moved := old
	moved.Origin = "https://new-pds.example.org"
	binding := Binding{Target: moved, Engine: &fakeEngine{}, Sync: after}
	if err := mux.MoveBinding(old, binding, func() error { return errors.New("not saved") }); err == nil {
		t.Fatal("unsaved move succeeded")
	}
	if got, _ := mux.SyncSource(old.SpaceURI); got != before {
		t.Fatal("a failed move changed the sync source")
	}
	if err := mux.MoveBinding(old, binding, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if got, _ := mux.SyncSource(old.SpaceURI); got != after {
		t.Fatal("the sync source still uses the previous PDS")
	}
}
