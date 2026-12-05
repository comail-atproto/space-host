package calendarapi

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var ErrAssertion = errors.New("calendarapi: actor assertion rejected")

type AssertionConfig struct {
	Issuer, Audience string
	CalendarID       string
	SpaceURI         string
	OwnerDID         string
	OwnerProfileID   string
	MemberDID        string
	MemberProfileID  string
	Epoch            string
}

type ActorClaims struct {
	CalendarID    string `json:"calendar_id"`
	SpaceURI      string `json:"space_uri"`
	OwnerDID      string `json:"owner_did"`
	Epoch         string `json:"epoch"`
	ProfileID     string `json:"profile_id"`
	Method        string `json:"method"`
	RequestTarget string `json:"request_target"`
	BodySHA256    string `json:"body_sha256"`
	jwt.RegisteredClaims
}

type Actor struct {
	DID       string
	ProfileID string
	Owner     bool
	JTI       string
}

func (Actor) String() string     { return "calendarapi.Actor(redacted)" }
func (a Actor) GoString() string { return a.String() }

// VerifyActorAssertion accepts only a short-lived Inbox assertion bound to one
// fixed calendar and the exact HTTP request bytes the adapter is forwarding.
func VerifyActorAssertion(raw string, key ed25519.PublicKey, config AssertionConfig, method, requestTarget string, body []byte, now time.Time) (Actor, error) {
	if len(key) != ed25519.PublicKeySize || raw == "" || len(raw) > 8192 || config.Issuer == "" || config.Audience == "" || config.CalendarID == "" || config.SpaceURI == "" || config.OwnerDID == "" || config.OwnerProfileID == "" || (config.MemberDID == "") != (config.MemberProfileID == "") || config.OwnerDID == config.MemberDID || method == "" || requestTarget == "" {
		return Actor{}, ErrAssertion
	}
	claims := new(ActorClaims)
	parser := jwt.NewParser(jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}), jwt.WithIssuer(config.Issuer), jwt.WithAudience(config.Audience), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithTimeFunc(func() time.Time { return now }))
	token, err := parser.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodEdDSA || token.Header["typ"] != "JWT" {
			return nil, ErrAssertion
		}
		return key, nil
	})
	if err != nil || token == nil || !token.Valid {
		return Actor{}, ErrAssertion
	}
	issued, expires := claims.IssuedAt, claims.ExpiresAt
	if issued == nil || expires == nil || expires.Time.After(issued.Time.Add(60*time.Second)) || issued.Time.After(now.Add(5*time.Second)) || expires.Time.After(now.Add(65*time.Second)) || expires.Time.Sub(issued.Time) <= 0 {
		return Actor{}, ErrAssertion
	}
	if len(claims.Audience) != 1 || claims.Audience[0] != config.Audience || claims.Issuer != config.Issuer || len(claims.ID) < 16 || len(claims.ID) > 128 || !safeTokenID(claims.ID) {
		return Actor{}, ErrAssertion
	}
	if claims.CalendarID != config.CalendarID || claims.SpaceURI != config.SpaceURI || claims.OwnerDID != config.OwnerDID || claims.Epoch != config.Epoch || claims.Method != method || claims.RequestTarget != requestTarget || len(claims.BodySHA256) != sha256.Size*2 {
		return Actor{}, ErrAssertion
	}
	digest := sha256.Sum256(body)
	encoded := hex.EncodeToString(digest[:])
	if subtle.ConstantTimeCompare([]byte(encoded), []byte(claims.BodySHA256)) != 1 {
		return Actor{}, ErrAssertion
	}
	if claims.Subject == config.OwnerDID && claims.ProfileID == config.OwnerProfileID {
		return Actor{DID: claims.Subject, ProfileID: claims.ProfileID, Owner: true, JTI: claims.ID}, nil
	}
	if config.MemberDID != "" && claims.Subject == config.MemberDID && claims.ProfileID == config.MemberProfileID {
		return Actor{DID: claims.Subject, ProfileID: claims.ProfileID, JTI: claims.ID}, nil
	}
	return Actor{}, ErrAssertion
}

func safeTokenID(value string) bool {
	if strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}
