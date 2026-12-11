package main

import (
	"context"
	"net"
	"testing"
)

type countingStartupDNS struct{ calls int }

func (r *countingStartupDNS) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	r.calls++
	return []net.IPAddr{{IP: net.ParseIP("93.184.215.1")}}, nil
}
func TestStartupDNSReusesChecksOnlyUntilActivationFinishes(t *testing.T) {
	base := &countingStartupDNS{}
	resolver := newStartupDNS(base)
	for i := 0; i < 10000; i++ {
		addresses, err := resolver.LookupIPAddr(t.Context(), "pds.example.test")
		if err != nil || len(addresses) != 1 {
			t.Fatal(err)
		}
	}
	if base.calls != 1 {
		t.Fatalf("startup repeated DNS %d times", base.calls)
	}
	resolver.finish()
	for i := 0; i < 2; i++ {
		if _, err := resolver.LookupIPAddr(t.Context(), "pds.example.test"); err != nil {
			t.Fatal(err)
		}
	}
	if base.calls != 3 {
		t.Fatalf("live dials used startup DNS: calls=%d", base.calls)
	}
}
