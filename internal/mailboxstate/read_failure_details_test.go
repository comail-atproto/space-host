package mailboxstate

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

func TestContentReadsKeepTransportAndRenewalDetails(t *testing.T) {
	reset := &url.Error{Op: "Get", URL: "https://private-pds.example/xrpc/private", Err: &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)}}
	renewal := spacecredential.AcquisitionFailure("credential_exchange", "http_status", http.StatusTooManyRequests, errors.New("private-exchange-body"))
	reads := map[string]func(*officialspaces.Client) error{
		"recovery": func(client *officialspaces.Client) error {
			_, err := ReadOfficialSpacesRecoverySource(t.Context(), client)
			return err
		},
		"stored message": func(client *officialspaces.Client) error {
			_, _, err := ReadOfficialSpacesStoredMessage(t.Context(), client, "sha256-"+strings.Repeat("a", 64))
			return err
		},
	}
	for name, read := range reads {
		t.Run(name+" transport", func(t *testing.T) {
			inventory, blobs := validContentInventory(t)
			client, credentials := newSyntheticAuthenticatedClient(t, inventory, blobs)
			credentials.doErr = reset
			err := read(client)
			var transport *officialspaces.TransportError
			if !errors.As(err, &transport) || transport.Reason() != "connection_reset" || !errors.Is(err, officialspaces.ErrReadFailed) ||
				!errors.Is(err, ErrContentVerification) || strings.Contains(err.Error(), "private") {
				t.Fatalf("error=%v", err)
			}
		})
		t.Run(name+" renewal", func(t *testing.T) {
			inventory, blobs := validContentInventory(t)
			client, credentials := newSyntheticAuthenticatedClient(t, inventory, blobs)
			credentials.doErr = renewal
			err := read(client)
			var acquisition *spacecredential.AcquisitionError
			if !errors.As(err, &acquisition) || acquisition.Stage() != "credential_exchange" || acquisition.HTTPStatus() != http.StatusTooManyRequests ||
				!errors.Is(err, officialspaces.ErrReadCredential) || !errors.Is(err, ErrContentVerification) || errors.Is(err, errors.Unwrap(renewal)) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}
