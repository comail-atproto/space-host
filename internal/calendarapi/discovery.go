package calendarapi

import (
	"crypto/ed25519"
	"github.com/golang-jwt/jwt/v5"
	"time"
)

const DiscoveryAudience = "comail-space-host-calendar-discovery"
const DiscoveryPath = "/calendar/api/v1/target"

// Discovery authenticates identity only. It cannot authorize calendar reads,
// writes or a different target, and is accepted only on the fixed GET endpoint.
func VerifyDiscoveryAssertion(raw string, key ed25519.PublicKey, issuer, actor string, now time.Time) error {
	if len(key) != ed25519.PublicKeySize || raw == "" || len(raw) > 8192 || issuer == "" || actor == "" {
		return ErrAssertion
	}
	claims := new(jwt.RegisteredClaims)
	parser := jwt.NewParser(jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}), jwt.WithIssuer(issuer), jwt.WithAudience(DiscoveryAudience), jwt.WithSubject(actor), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithTimeFunc(func() time.Time { return now }))
	token, err := parser.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodEdDSA || token.Header["typ"] != "JWT" {
			return nil, ErrAssertion
		}
		return key, nil
	})
	if err != nil || token == nil || !token.Valid || len(claims.Audience) != 1 || len(claims.ID) < 16 || len(claims.ID) > 128 || !safeTokenID(claims.ID) || claims.IssuedAt == nil || claims.ExpiresAt == nil {
		return ErrAssertion
	}
	issued, expires := claims.IssuedAt.Time, claims.ExpiresAt.Time
	if issued.After(now.Add(5*time.Second)) || !expires.After(issued) || expires.After(issued.Add(time.Minute)) || expires.After(now.Add(65*time.Second)) {
		return ErrAssertion
	}
	return nil
}
