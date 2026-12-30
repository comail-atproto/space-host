// Package incoming names the Space where other accounts leave mail for a
// member, and the record that holds one email.
package incoming

const (
	// SpaceType is a Space that any account can write to and only its owner can
	// read in full.
	SpaceType = "email.atmos.incoming"
	// DeliveryCollection holds one email per record. The account that wrote the
	// record is the sender.
	DeliveryCollection = "email.atmos.delivery"
)

const (
	// SpaceKey is the key of the one incoming Space that Comail opens.
	SpaceKey = "primary"
	// DeclarationCollection holds the member's public record. Its mailbox field
	// names their incoming Space.
	DeclarationCollection = "email.atmos.declaration"
	// PermissionSet is the published permission set that a member allows to join.
	PermissionSet = "email.atmos.permissionAtmosphereMail"
)

// SpaceURI names the incoming Space that Comail opens for a member.
func SpaceURI(did string) string {
	return "at://" + did + "/space/" + SpaceType + "/" + SpaceKey
}
