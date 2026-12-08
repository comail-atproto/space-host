package spacecredential

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
)

func TestExchangeRateLimitLogsOnlyBoundedSeconds(t *testing.T) {
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, retryAfter, policy      string
		status, wantRetry, wantWindow int
	}{
		{"good values", "120", `100;w=3600`, http.StatusTooManyRequests, 120, 3600},
		{"named policy", "0", `"default";q=10;w=60, "burst";q=2;w=1`, http.StatusTooManyRequests, 0, 60},
		{"unparsable", "soon", `100;w=later`, http.StatusTooManyRequests, -1, -1},
		{"huge", "99999999999999999999999", `1;w=999999`, http.StatusTooManyRequests, 86400, 86400},
		{"negative", "-5", `1;w=-5`, http.StatusTooManyRequests, -1, -1},
		{"overflow then junk", "99999999999999999999999junk", `1;w=99999999999999999999999junk`, http.StatusTooManyRequests, -1, -1},
		{"retry alone", "7", "", http.StatusTooManyRequests, 7, -1},
		{"window alone", "", `5;w=9`, http.StatusTooManyRequests, -1, 9},
		{"HTTP-date", "Wed, 21 Oct 2026 07:28:00 GMT", "", http.StatusTooManyRequests, -1, -1},
		{"absent", "", "", http.StatusTooManyRequests, -1, -1},
		{"not a 429", "120", `100;w=3600`, http.StatusBadRequest, -1, -1},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if test.retryAfter != "" {
					w.Header().Set("Retry-After", test.retryAfter)
				}
				if test.policy != "" {
					w.Header().Set("RateLimit-Policy", test.policy)
				}
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(`{"error":"RateLimitExceeded","message":"did:plc:privatemember"}`))
			}))
			defer server.Close()
			x, err := New(Config{SpaceURI: testSpaceURI, SpaceHostOrigin: server.URL, SigningKeys: &staticSigningResolver{did: testSpaceDID, kid: "#atproto", key: public, origin: server.URL}, AllowHTTP: true, AppAccess: AppAccessOpen, Now: func() time.Time { return testNow }})
			if err != nil {
				t.Fatal(err)
			}
			_, err = x.Acquire(t.Context(), &fakeDelegationSource{tokens: []string{"synthetic-delegation"}})
			var details *AcquisitionError
			if !errors.As(err, &details) || details.UpstreamError() != "RateLimitExceeded" {
				t.Fatalf("details = %+v", details)
			}
			redacted := AcquisitionFailure("credential_issuer", "issue_reader", 0, details.Redacted(errors.New("public")))
			if !errors.As(redacted, &details) {
				t.Fatal("redaction lost the details")
			}
			retry, retryOK := details.RetryAfterSeconds()
			window, windowOK := details.RateLimitWindowSeconds()
			if retryOK != (test.wantRetry >= 0) || (retryOK && retry != test.wantRetry) || windowOK != (test.wantWindow >= 0) || (windowOK && window != test.wantWindow) {
				t.Fatalf("retry=%d,%t window=%d,%t; want %d and %d", retry, retryOK, window, windowOK, test.wantRetry, test.wantWindow)
			}
		})
	}
}
