package calendarapi

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestConsentRightsDoNotExpandViewerOrRSVP(t *testing.T) {
	if got := intersectRole("viewer", "editor"); got != "viewer" {
		t.Fatalf("consented read role widened to %q", got)
	}
	if roleCanMutate("viewer") {
		t.Fatal("read-only sharing preset may edit or RSVP")
	}
	if !roleCanMutate("editor") || !roleCanMutate("owner") {
		t.Fatal("read-write and owner actions were disabled")
	}
}

func TestMemberCalendarListingReusesVerifiedRequestAuthorization(t *testing.T) {
	backend := &CanonicalBackend{memberDID: "did:plc:member"}
	members, err := backend.currentMembers(context.Background(), nil, Actor{DID: "did:plc:member"}, "viewer")
	if err != nil || len(members) != 1 || members[0].DID != "did:plc:member" || members[0].Role != "viewer" || !members[0].IsCurrentUser {
		t.Fatalf("verified member listing tried to reacquire authorization: members=%+v err=%v", members, err)
	}
}

func TestOfferRoleIsVisibleOnlyToTheConfiguredOwner(t *testing.T) {
	backend := &CanonicalBackend{ownerDID: "did:plc:owner", offerRole: "editor"}
	ownerCalendar := Calendar{ID: "cal_test", MyRole: "owner", OfferRole: backend.ownerOfferRole(Actor{DID: "did:plc:owner", Owner: true})}
	ownerJSON, err := json.Marshal(ownerCalendar)
	if err != nil || !strings.Contains(string(ownerJSON), `"offerRole":"editor"`) {
		t.Fatalf("owner offer role missing from calendar DTO: %s err=%v", ownerJSON, err)
	}
	memberCalendar := Calendar{ID: "cal_test", MyRole: "viewer", OfferRole: backend.ownerOfferRole(Actor{DID: "did:plc:member"})}
	memberJSON, err := json.Marshal(memberCalendar)
	if err != nil || strings.Contains(string(memberJSON), "offerRole") {
		t.Fatalf("member calendar DTO disclosed the owner share role: %s err=%v", memberJSON, err)
	}
}
