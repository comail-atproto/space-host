package calendarapi

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestVerifyRequestBoundAssertion(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	config := AssertionConfig{
		Issuer: "https://inbox.example", Audience: "comail-space-host-calendar",
		CalendarID: "cal_test", SpaceURI: "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/space/email.atmos.calendarPrototype/shared",
		OwnerDID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", OwnerProfileID: "owner-profile",
		MemberDID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", MemberProfileID: "member-profile",
		Epoch: "spaces-alpha-20261001-calendar-prototype-v1",
	}
	body := []byte(`{"requestId":"req-1"}`)
	target := "/calendar/api/v1/events/evt-1?after=2026-10-01T00%3A00%3A00Z"
	sign := func(subject, profile, method, path string, requestBody []byte, expiry time.Time) string {
		digest := sha256.Sum256(requestBody)
		claims := ActorClaims{
			CalendarID: config.CalendarID, SpaceURI: config.SpaceURI, OwnerDID: config.OwnerDID,
			Epoch: config.Epoch, ProfileID: profile, Method: method, RequestTarget: path,
			BodySHA256: hex.EncodeToString(digest[:]),
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer: config.Issuer, Subject: subject, Audience: jwt.ClaimStrings{config.Audience},
				ExpiresAt: jwt.NewNumericDate(expiry), IssuedAt: jwt.NewNumericDate(now), ID: "0123456789abcdef0123456789abcdef",
			},
		}
		token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
		encoded, signErr := token.SignedString(private)
		if signErr != nil {
			t.Fatal(signErr)
		}
		return encoded
	}
	t.Run("accepts exact member binding", func(t *testing.T) {
		token := sign(config.MemberDID, config.MemberProfileID, http.MethodPut, target, body, now.Add(45*time.Second))
		actor, err := VerifyActorAssertion(token, public, config, http.MethodPut, target, body, now)
		if err != nil || actor.DID != config.MemberDID || actor.ProfileID != config.MemberProfileID {
			t.Fatalf("actor=%+v err=%v", actor, err)
		}
	})
	t.Run("accepts an Inbox clock up to five seconds ahead", func(t *testing.T) {
		token := sign(config.MemberDID, config.MemberProfileID, http.MethodPut, target, body, now.Add(45*time.Second))
		discovery, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.RegisteredClaims{Issuer: config.Issuer, Subject: config.OwnerDID, Audience: jwt.ClaimStrings{DiscoveryAudience},
			IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(45 * time.Second)), ID: "synthetic-discovery-0001"}).SignedString(private)
		if err != nil {
			t.Fatal(err)
		}
		for ahead, want := range map[time.Duration]bool{0: true, time.Millisecond: true, 5 * time.Second: true, 5*time.Second + time.Millisecond: false} {
			if _, err := VerifyActorAssertion(token, public, config, http.MethodPut, target, body, now.Add(-ahead)); (err == nil) != want {
				t.Errorf("actor, clock %s ahead: err = %v, want accepted = %v", ahead, err, want)
			}
			if err := VerifyDiscoveryAssertion(discovery, public, config.Issuer, config.OwnerDID, now.Add(-ahead)); (err == nil) != want {
				t.Errorf("discovery, clock %s ahead: err = %v, want accepted = %v", ahead, err, want)
			}
		}
	})
	t.Run("rejects a management profile as an actor profile", func(t *testing.T) {
		body := []byte(`{"requestId":"request-0000000001"}`)
		for _, path := range []string{"/calendar/api/v1/owner/membership/start", "/calendar/api/v1/share"} {
			token := sign(config.OwnerDID, "membership-profile", http.MethodPost, path, body, now.Add(time.Minute))
			if _, err := VerifyActorAssertion(token, public, config, http.MethodPost, path, body, now); err == nil {
				t.Fatalf("management profile accepted on %s", path)
			}
		}
	})
	tests := []struct {
		name, subject, profile, method, path string
		body                                 []byte
		expiry                               time.Time
	}{
		{name: "wrong method", subject: config.MemberDID, profile: config.MemberProfileID, method: http.MethodPost, path: target, body: body, expiry: now.Add(time.Minute)},
		{name: "wrong request target", subject: config.MemberDID, profile: config.MemberProfileID, method: http.MethodPut, path: "/calendar/api/v1/events/other", body: body, expiry: now.Add(time.Minute)},
		{name: "wrong body", subject: config.MemberDID, profile: config.MemberProfileID, method: http.MethodPut, path: target, body: []byte(`{"requestId":"other"}`), expiry: now.Add(time.Minute)},
		{name: "profile does not match actor", subject: config.OwnerDID, profile: config.MemberProfileID, method: http.MethodPut, path: target, body: body, expiry: now.Add(time.Minute)},
		{name: "expired", subject: config.MemberDID, profile: config.MemberProfileID, method: http.MethodPut, path: target, body: body, expiry: now},
		{name: "too long", subject: config.MemberDID, profile: config.MemberProfileID, method: http.MethodPut, path: target, body: body, expiry: now.Add(61 * time.Second)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token := sign(tt.subject, tt.profile, tt.method, tt.path, tt.body, tt.expiry)
			if _, err := VerifyActorAssertion(token, public, config, http.MethodPut, target, body, now); err == nil {
				t.Fatal("invalid actor assertion accepted")
			}
		})
	}
}
