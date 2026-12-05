package spaceuri

import "testing"

func TestWireAndInternalRoundTrip(t *testing.T) {
	for _, tc := range []struct{ internal, wire string }{
		{"at://did:plc:alice/space/email.atmos.mailbox/primary", "at:space/did:plc:alice/email.atmos.mailbox/primary"},
		{"at://did:plc:alice/space/email.atmos.mailbox/primary/did:plc:bob/email.atmos.mailbox.message/sha256-a",
			"at:space/did:plc:alice/email.atmos.mailbox/primary/did:plc:bob/email.atmos.mailbox.message/sha256-a"},
		{"at://did:web:space_host.example/space/email.atmos.contacts/personal", "at:space/did:web:space_host.example/email.atmos.contacts/personal"},
	} {
		if got := Wire(tc.internal); got != tc.wire {
			t.Fatalf("Wire(%q) = %q, want %q", tc.internal, got, tc.wire)
		}
		if got := Wire(tc.wire); got != tc.wire {
			t.Fatalf("Wire is not idempotent for %q: %q", tc.wire, got)
		}
		if got := Internal(tc.wire); got != tc.internal {
			t.Fatalf("Internal(%q) = %q, want %q", tc.wire, got, tc.internal)
		}
		if got := Internal(tc.internal); got != tc.internal {
			t.Fatalf("Internal is not idempotent for %q: %q", tc.internal, got)
		}
	}
}

func TestLeavesOtherValuesUnchanged(t *testing.T) {
	for _, value := range []string{
		"",
		"at://did:plc:alice/email.atmos.mailbox.message/3k",                // public record
		"at://alice.example/space/email.atmos.mailbox/primary",             // handle authority
		"at://did:plc:alice/space/email.atmos.mailbox",                     // too short
		"at://did:plc:alice/space/email.atmos.mailbox/primary/did:plc:bob", // wrong length
		"at:space/alice.example/email.atmos.mailbox/primary",
		"at:space/did:plc:alice/email.atmos.mailbox",
		"https://example.com/space/x/y",
	} {
		if got := Wire(value); got != value {
			t.Fatalf("Wire(%q) = %q, want unchanged", value, got)
		}
		if got := Internal(value); got != value {
			t.Fatalf("Internal(%q) = %q, want unchanged", value, got)
		}
	}
}
