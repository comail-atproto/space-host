package oauthclient

import (
	"runtime"
	"testing"
)

func TestManagersDoNotStartPerAccountBackgroundWorkers(t *testing.T) {
	before := runtime.NumGoroutine()
	for i := 0; i < 64; i++ {
		manager, err := New(Config{DID: testMemberDID, Origin: "https://pds.example.test", CallbackURL: "https://broker.example.test/oauth/steady/callback", ClientID: "https://broker.example.test/oauth/client/synthetic/steady.json", SpaceKey: "primary", Resolver: fixedResolver{"93.184.215.1"}}, &testAuthStore{})
		if err != nil {
			t.Fatal(err)
		}
		if manager.app.Dir == nil || manager.app.Resolver == nil || manager.app.Resolver.Client == nil {
			t.Fatal("manager lost configured discovery")
		}
	}
	if growth := runtime.NumGoroutine() - before; growth > 4 {
		t.Fatalf("64 idle accounts started %d background workers", growth)
	}
}
