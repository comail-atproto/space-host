package officialspaces

import (
	"strings"

	"github.com/comail-atproto/space-host/internal/spaceuri"
)

const (
	// HabitatCompatibilityBaseCommit and HabitatMailboxPatchSHA256 identify the
	// reviewed private source contract. They do not attest a hosted deployment.
	HabitatCompatibilityBaseCommit = "d828cb19ea55a007b0053606f09e742a5b433632"
	HabitatMailboxPatchSHA256      = "31bc99a7c4895a236ea2dc48b18e6e2e2c1cdd451b6884b2e3ea249901a4ce18"
	// HabitatPinnedEpoch requires immutable mailbox history, atomic creates,
	// member-signed stable exports, and Comail's pinned application schemas.
	// A deployment needs its own authority certificate and admission evidence.
	HabitatPinnedEpoch = "habitat-private-mailbox-20260911-member-signed-v1-31bc99a7c489-mailbox-ffac1ed25e7e"
)

// NewHabitat selects the separate Habitat wire contract. Credentials remain
// scoped to the exact target and owned by the caller's broker. This does not
// register, certify, provision, or enable a Habitat deployment.
func NewHabitat(config Config, writer WriterSource, reader CredentialSource) (*Client, error) {
	return newClient(config, writer, reader, HabitatPinnedEpoch)
}

// SupportsMailboxEpoch reports whether epoch is in the closed list of source
// formats understood by the sealed snapshot and mailbox reducers. Compatibility
// is not certification.
func SupportsMailboxEpoch(epoch string) bool {
	return epoch == PinnedEpoch || epoch == HabitatPinnedEpoch || epoch == GroupMailboxEpoch
}

// wireSpaceURI returns the Space URI form the target's host accepts. Habitat
// keeps the at://{did}/space/ form; Spaces hosts use at:space/ since the
// November 24, 2026 alpha.
func wireSpaceURI(target Target) string {
	if target.Epoch == HabitatPinnedEpoch {
		return target.SpaceURI
	}
	return spaceuri.Wire(target.SpaceURI)
}

func (c *Client) endpoint(endpoint string) string {
	if c.target.Epoch == HabitatPinnedEpoch {
		return strings.Replace(endpoint, "com.atproto.", "network.habitat.", 1)
	}
	return endpoint
}

func (c *Client) createResultType() string {
	if c.target.Epoch == HabitatPinnedEpoch {
		return c.endpoint(applyWritesEndpoint) + "#result"
	}
	return createResultType
}
