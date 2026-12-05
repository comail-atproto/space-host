// Package spaceuri converts Space URIs between Comail's stored form and the
// form Spaces hosts use on the wire.
//
// Comail keeps the alpha form at://{spaceDid}/space/{type}/{key}[/{author}/{collection}/{rkey}]
// as its internal identifier. Calendar, contact and profile IDs are digests of
// it, and some of those IDs are stored in PDS records, so the stored form
// cannot change. Since the November 24, 2026 alpha, hosts and the SDK accept
// only at:space/{spaceDid}/{type}/{key}[/...]. Convert with Wire before a value
// leaves Comail and with Internal when a host value is compared or stored.
package spaceuri

import "strings"

const (
	internalPrefix = "at://"
	wirePrefix     = "at:space/"
)

// Wire returns the at:space/ form of an internal Space or Space record URI.
// Other values, including wire-form URIs, are returned unchanged.
func Wire(value string) string {
	rest, ok := strings.CutPrefix(value, internalPrefix)
	if !ok {
		return value
	}
	parts := strings.Split(rest, "/")
	if len(parts) < 2 || parts[1] != "space" || !validParts(append([]string{parts[0]}, parts[2:]...)) {
		return value
	}
	return wirePrefix + parts[0] + "/" + strings.Join(parts[2:], "/")
}

// Internal returns Comail's stored form of a wire-form Space or Space record
// URI. Other values, including internal-form URIs, are returned unchanged.
func Internal(value string) string {
	rest, ok := strings.CutPrefix(value, wirePrefix)
	if !ok {
		return value
	}
	parts := strings.Split(rest, "/")
	if !validParts(parts) {
		return value
	}
	return internalPrefix + parts[0] + "/space/" + strings.Join(parts[1:], "/")
}

// validParts accepts a Space DID followed by type and key, optionally followed
// by author DID, collection and record key. Full validation stays with callers.
func validParts(parts []string) bool {
	if len(parts) != 3 && len(parts) != 6 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
	}
	return strings.HasPrefix(parts[0], "did:") && (len(parts) == 3 || strings.HasPrefix(parts[3], "did:"))
}
