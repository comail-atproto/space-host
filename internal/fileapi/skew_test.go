package fileapi

import (
	"crypto/ed25519"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Inbox and Space Host run on two servers. The clock of Inbox can be a little ahead,
// and its times are whole seconds.
func TestAssertionFromAClockSlightlyAhead(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	config := HandlerConfig{Issuer: "https://inbox.example", ActorDID: "did:plc:abcdefghijklmnopqrstuvwx", SpaceURI: "at://x", ProfileID: "p", Epoch: "e"}
	issued := time.Date(2026, 12, 30, 15, 3, 6, 0, time.UTC)
	raw, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, ActorClaims{SpaceURI: config.SpaceURI, OwnerDID: config.ActorDID, Epoch: config.Epoch, ProfileID: config.ProfileID,
		Method: http.MethodPost, RequestTarget: "/x", BodySHA256: strings.Repeat("a", 64), RegisteredClaims: jwt.RegisteredClaims{Issuer: config.Issuer, Subject: config.ActorDID,
			Audience: jwt.ClaimStrings{FilesAudience}, IssuedAt: jwt.NewNumericDate(issued), ExpiresAt: jwt.NewNumericDate(issued.Add(45 * time.Second)), ID: "synthetic-request-1234"}}).SignedString(private)
	if err != nil {
		t.Fatal(err)
	}
	for ahead, want := range map[time.Duration]bool{0: true, time.Millisecond: true, 5 * time.Second: true, 5*time.Second + time.Millisecond: false} {
		if _, ok := VerifyAssertion(config, public, FilesAudience, raw, http.MethodPost, "/x", issued.Add(-ahead)); ok != want {
			t.Errorf("clock %s ahead: accepted = %v, want %v", ahead, ok, want)
		}
	}
}
