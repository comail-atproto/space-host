package authorityv3

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/comail-atproto/space-host/internal/spacesdk"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRequestWorkClass(t *testing.T) {
	for _, tc := range []struct {
		path, header string
		want         spacesdk.Class
	}{
		{"/v3/capabilities", "", spacesdk.Interactive},
		{"/v3/inventory", "", spacesdk.Interactive},
		{"/v3/messages/read", "", spacesdk.Interactive},
		{"/v3/submissions/intent", "", spacesdk.Interactive},
		{"/v3/submissions/claim", "", spacesdk.Background},
		{"/v3/submissions/resolve", "", spacesdk.Background},
		{"/v3/snapshot", "", spacesdk.Background},
		{"/v3/imap/mailbox", "", spacesdk.Interactive},
		{"/v3/messages/store", "", spacesdk.Delivery},
		{"/v3/capabilities", "delivery", spacesdk.Delivery},
		{"/v3/inventory", "background", spacesdk.Background},
		{"/v3/messages/store", "interactive", spacesdk.Interactive},
		{"/v3/inventory", "untrusted-value", spacesdk.Interactive},
	} {
		r := httptest.NewRequest("POST", tc.path, nil)
		r.Header.Set("X-Comail-Work-Class", tc.header)
		if got := requestClass(r); got != tc.want {
			t.Fatalf("%s %q: %s want %s", tc.path, tc.header, got, tc.want)
		}
	}
}

type resolutionAdmissionEngine struct{ *fakeEngine }

func (e resolutionAdmissionEngine) Capabilities(ctx context.Context) (Capabilities, error) {
	err := spacesdk.Call(ctx, map[string]string{"action": "invalid"}, nil, new(any))
	return Capabilities{}, err
}

func TestSubmissionResolutionUsesBackgroundAdmission(t *testing.T) {
	target := testTarget()
	mux, err := NewMultiplexerWithSubmissionTokens("authority", "inbox", "relay", []Binding{{Target: target, Engine: resolutionAdmissionEngine{&fakeEngine{}}}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(submissionTargetRequest{Version: ProtocolVersion, ActorDID: target.RepoDID})
	r := httptest.NewRequest("POST", "/v3/submissions/resolve", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer relay")
	r.Header.Set("Content-Type", "application/json")
	var observed spacesdk.Class
	r = r.WithContext(spacesdk.WithQueueObserver(r.Context(), func(class spacesdk.Class, _ time.Duration, _ bool) { observed = class }))
	mux.ServeHTTP(httptest.NewRecorder(), r)
	if observed != spacesdk.Background {
		t.Fatalf("resolution class=%q", observed)
	}
}
