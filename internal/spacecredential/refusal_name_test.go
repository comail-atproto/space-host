package spacecredential

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
)

func TestExchangeRefusalLogsOnlyAKnownErrorName(t *testing.T) {
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, body, want, header, challenge string
		status                              int
	}{
		{"known name", `{"error":"InvalidDelegationToken","message":"did:plc:privatemember"}`, "InvalidDelegationToken", "", "", http.StatusBadRequest},
		{"replay", `{"error":"JwtReplayed"}`, "JwtReplayed", "", "", http.StatusBadRequest},
		{"unknown name", `{"error":"did:plc:privatemember"}`, "other", "", "", http.StatusBadRequest},
		{"no JSON", `private member text`, "", "", "", http.StatusBadRequest},
		{"cut at 4 KiB", `{"error":"InvalidDelegationToken","message":"` + strings.Repeat("p", 5000) + `"}`, "", "", "", http.StatusBadRequest},
		{"401 with challenge", `{"error":"JwtReplayed"}`, "JwtReplayed", `DPoP error="invalid_dpop_proof"`, "invalid_dpop_proof", http.StatusUnauthorized},
		{"401 without challenge", `{"error":"JwtReplayed"}`, "JwtReplayed", "", "none", http.StatusUnauthorized},
		{"401 with unknown challenge", `{}`, "", `DPoP error="did:plc:privatemember"`, "other", http.StatusUnauthorized},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if test.header != "" {
					w.Header().Set("WWW-Authenticate", test.header)
				}
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			x, err := New(Config{SpaceURI: testSpaceURI, SpaceHostOrigin: server.URL, SigningKeys: &staticSigningResolver{did: testSpaceDID, kid: "#atproto", key: public, origin: server.URL}, AllowHTTP: true, AppAccess: AppAccessOpen, Now: func() time.Time { return testNow }})
			if err != nil {
				t.Fatal(err)
			}
			_, err = x.Acquire(t.Context(), &fakeDelegationSource{tokens: []string{"synthetic-delegation"}})
			var details *AcquisitionError
			if !errors.As(err, &details) || details.Stage() != "credential_exchange" || details.Reason() != "http_status" ||
				details.HTTPStatus() != test.status || details.UpstreamError() != test.want || details.UpstreamChallenge() != test.challenge {
				t.Fatalf("details = %+v, want upstream error %q and challenge %q", details, test.want, test.challenge)
			}
			if strings.Contains(err.Error(), "privatemember") || strings.Contains(err.Error(), "ppp") {
				t.Fatal("refusal body escaped")
			}
		})
	}
}

type refusedDelegation struct{ name, challenge string }

func (e refusedDelegation) Error() string         { return "private-provider-text" }
func (e refusedDelegation) FailureReason() string { return "http_status" }
func (e refusedDelegation) HTTPStatus() int       { return http.StatusUnauthorized }
func (e refusedDelegation) XRPCErrorName() string { return e.name }
func (e refusedDelegation) AuthChallenge() string { return e.challenge }

func TestDelegationRefusalLogsOnlyKnownNameAndChallenge(t *testing.T) {
	for _, test := range []struct{ name, challenge, wantName, wantChallenge string }{
		{"RepoDeactivated", "none", "RepoDeactivated", "none"},
		{"AuthMissing", "present", "AuthMissing", "present"},
		{"AccountTakedown", "none", "AccountTakedown", "none"},
		{"AccountDeactivated", "none", "AccountDeactivated", "none"},
		{"InvalidToken", "none", "InvalidToken", "none"},
		{"ExpiredToken", "none", "ExpiredToken", "none"},
		{"BadJwtSignature", "present", "BadJwtSignature", "present"},
		{"did:plc:privatemember", "invalid_dpop_proof", "other", "invalid_dpop_proof"},
		{"", `realm="did:plc:privatemember"`, "", "other"},
		{"", "", "", ""},
	} {
		err := AcquisitionFailure("credential_delegation", "http_status", 0, refusedDelegation{test.name, test.challenge})
		var details *AcquisitionError
		if !errors.As(err, &details) || details.Reason() != "http_status" || details.HTTPStatus() != http.StatusUnauthorized ||
			details.UpstreamError() != test.wantName || details.UpstreamChallenge() != test.wantChallenge {
			t.Fatalf("%+v: details = %+v", test, details)
		}
		redacted := AcquisitionFailure("credential_issuer", "issue_reader", 0, details.Redacted(errors.New("public")))
		if !errors.As(redacted, &details) || details.UpstreamError() != test.wantName || details.UpstreamChallenge() != test.wantChallenge {
			t.Fatalf("%+v: redaction or wrapping lost the refusal details", test)
		}
	}
}
