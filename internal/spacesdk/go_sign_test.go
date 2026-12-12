package spacesdk

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestGoSignRequestParity(t *testing.T) {
	t.Setenv("COMAIL_SPACES_READ_VERIFY", "")
	o := startOracle(t)
	pool := useRealPool(t, 1)
	for _, account := range []string{"a", "b"} {
		a := o.accounts[account]
		key, err := base64.StdEncoding.DecodeString(a.Key)
		if err != nil {
			t.Fatal(err)
		}
		for _, token := range []string{a.Token, " synthetic ", `synthetic"\\token`} {
			got, err := SignRequest(t.Context(), key, token, a.Repo)
			if err != nil {
				t.Fatal(err)
			}
			var reference struct {
				Accepted bool
				Result   map[string]string
			}
			o.must(t, map[string]any{"op": "verify", "input": map[string]any{"action": "sign", "key": key, "token": token, "audience": a.Repo}}, &reference)
			if !reference.Accepted {
				t.Fatal("SDK rejected signing fixture")
			}
			for _, name := range []string{"authorization", "atproto-space-audience", "signature-input"} {
				if got[name] != reference.Result[name] {
					t.Fatalf("header %s differs from SDK", name)
				}
			}
			var verified bool
			o.must(t, map[string]any{"op": "verifyRequest", "headers": got, "account": account}, &verified)
			if !verified {
				t.Fatal("SDK rejected Go signature")
			}
		}
	}
	if len(poolPIDs(pool)) != 0 {
		t.Fatal("common signing started an SDK worker")
	}
}

func TestGoSignRequestSDKSwitch(t *testing.T) {
	o := startOracle(t)
	a := o.accounts["a"]
	key, err := base64.StdEncoding.DecodeString(a.Key)
	if err != nil {
		t.Fatal(err)
	}
	pool := useRealPool(t, 1)
	pool.node = "/missing-synthetic-node"
	t.Setenv("COMAIL_SPACES_READ_VERIFY", "sdk")
	if _, err := SignRequest(t.Context(), key, a.Token, a.Repo); !errors.Is(err, ErrVerification) {
		t.Fatal("SDK signing switch was ignored")
	}
}

func TestGoSignRequestValidationEndsLease(t *testing.T) {
	o := startOracle(t)
	a := o.accounts["a"]
	key, err := base64.StdEncoding.DecodeString(a.Key)
	if err != nil {
		t.Fatal(err)
	}
	ctx, closeLease := WithLease(t.Context(), a.Repo, a.Space)
	defer closeLease()
	if _, err := SignRequest(ctx, key, strings.Repeat("x", maxHeader), a.Repo); !errors.Is(err, ErrVerification) {
		t.Fatal("oversized signing input accepted")
	}
	lease := ctx.Value(leaseKey{}).(*isolateLease)
	lease.mu.Lock()
	ended := lease.ended
	lease.mu.Unlock()
	if !ended {
		t.Fatal("failed signing left the lease active")
	}
}

func TestGoSignRequestFallbackAndLimits(t *testing.T) {
	t.Setenv("COMAIL_SPACES_READ_VERIFY", "")
	o := startOracle(t)
	a := o.accounts["a"]
	key, err := base64.StdEncoding.DecodeString(a.Key)
	if err != nil {
		t.Fatal(err)
	}
	log := withProbe(t, "", nil)
	useRealPool(t, 1)
	// Headers accepts tabs after normalization; the narrow Go profile defers it.
	for _, token := range []string{"synthetic\ttoken", "synthetic\ninvalid", strings.Repeat("x", maxHeader)} {
		var reference map[string]string
		wantErr := Call(t.Context(), map[string]any{"action": "sign", "key": key, "token": token, "audience": a.Repo}, nil, &reference)
		_, before := readProbe(t, log)
		got, err := SignRequest(t.Context(), key, token, a.Repo)
		_, after := readProbe(t, log)
		wantCalls := 1
		if len(token) == maxHeader {
			wantCalls = 0
		}
		if len(after)-len(before) != wantCalls {
			t.Fatalf("SDK sign calls=%d, want %d", len(after)-len(before), wantCalls)
		}
		if (err == nil) != (wantErr == nil) || (err == nil && got["authorization"] != reference["authorization"]) {
			t.Fatal("signing fallback differs from SDK")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, ctx := range []context.Context{nil, ctx} {
		if _, err := SignRequest(ctx, key, a.Token, a.Repo); !errors.Is(err, ErrVerification) {
			t.Fatal("invalid context accepted")
		}
	}
	if _, err := SignRequest(t.Context(), []byte{1}, a.Token, a.Repo); !errors.Is(err, ErrVerification) {
		t.Fatal("invalid key accepted")
	}
	ctx, closeLease := WithLease(t.Context(), o.accounts["b"].Repo, o.accounts["b"].Space)
	defer closeLease()
	if _, err := SignRequest(ctx, key, a.Token, a.Repo); !errors.Is(err, ErrVerification) {
		t.Fatal("foreign lease accepted")
	}
}
