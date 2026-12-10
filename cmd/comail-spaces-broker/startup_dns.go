package main

import (
	"context"
	"net"
	"sync"

	"github.com/comail-atproto/space-host/internal/oauthclient"
)

// Constructors check the same provider for every saved account. Reuse those
// checks during activation, then resolve current DNS on every new connection.
type startupDNS struct {
	mu      sync.Mutex
	base    oauthclient.IPResolver
	entries map[string][]net.IPAddr
}

func newStartupDNS(base oauthclient.IPResolver) *startupDNS {
	if base == nil {
		base = net.DefaultResolver
	}
	return &startupDNS{base: base, entries: make(map[string][]net.IPAddr)}
}

func (r *startupDNS) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	if r.entries == nil {
		r.mu.Unlock()
		return r.base.LookupIPAddr(ctx, host)
	}
	defer r.mu.Unlock()
	addresses, found := r.entries[host]
	if !found {
		var err error
		addresses, err = r.base.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		r.entries[host] = addresses
	}
	copied := make([]net.IPAddr, len(addresses))
	for i, address := range addresses {
		copied[i] = net.IPAddr{IP: append(net.IP(nil), address.IP...), Zone: address.Zone}
	}
	return copied, nil
}

func (r *startupDNS) finish() { r.mu.Lock(); defer r.mu.Unlock(); r.entries = nil }
