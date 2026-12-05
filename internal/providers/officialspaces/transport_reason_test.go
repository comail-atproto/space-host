package officialspaces

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spacesdk"
)

func privateRequestError(cause error) error {
	return &url.Error{Op: "Get", URL: "https://private-pds.example/xrpc/private", Err: cause}
}

func TestReadTransportFailuresNameTheirKind(t *testing.T) {
	for _, test := range []struct {
		name, reason string
		err          error
	}{
		{name: "reset", reason: "connection_reset", err: privateRequestError(&net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)})},
		{name: "refused", reason: "connection_refused", err: privateRequestError(&net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)})},
		{name: "dns", reason: "dns", err: privateRequestError(&net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "private-pds.example"}})},
		{name: "tls record", reason: "tls", err: privateRequestError(tls.RecordHeaderError{Msg: "private"})},
		{name: "tls certificate", reason: "tls", err: privateRequestError(&tls.CertificateVerificationError{Err: errors.New("private")})},
		{name: "unexpected eof", reason: "eof", err: privateRequestError(io.ErrUnexpectedEOF)},
		{name: "eof", reason: "eof", err: privateRequestError(io.EOF)},
		{name: "other network", reason: "network", err: privateRequestError(&net.OpError{Op: "read", Net: "tcp", Err: errors.New("private")})},
		{name: "closed reader", reason: "credential_closed", err: spacecredential.ErrCredentialClosed},
		{name: "expired reader", reason: "credential_expired", err: spacecredential.ErrCredentialExpired},
		{name: "unknown", reason: "other", err: errors.New("private-pds.example said no")},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := redactReadTransportError(t.Context(), test.err)
			var transport *TransportError
			if !errors.Is(err, ErrReadTransport) || !errors.As(err, &transport) || transport.Reason() != test.reason {
				t.Fatalf("error=%v; want reason %q", err, test.reason)
			}
			if strings.Contains(err.Error(), "private") {
				t.Fatalf("private text kept: %q", err.Error())
			}
		})
	}
}

func TestReadKeepsCredentialRenewalStatus(t *testing.T) {
	renewal := spacecredential.AcquisitionFailure("credential_exchange", "http_status", http.StatusTooManyRequests, errors.New("private-exchange-body"))
	err := redactReadTransportError(t.Context(), renewal)
	var acquisition *spacecredential.AcquisitionError
	if !errors.Is(err, ErrReadCredential) || errors.Is(err, ErrReadTransport) || !errors.As(err, &acquisition) ||
		acquisition.Stage() != "credential_exchange" || acquisition.HTTPStatus() != http.StatusTooManyRequests {
		t.Fatalf("error=%v", err)
	}
	if errors.Is(err, errors.Unwrap(renewal)) || strings.Contains(err.Error(), "private") {
		t.Fatalf("private cause kept: %v", err)
	}
}

func TestReadRequestReportsTransportKind(t *testing.T) {
	reader := &scriptedSource{newDoer: func(int) *scriptedDoer {
		return &scriptedDoer{handle: func(*http.Request, string) (*http.Response, error) {
			return nil, privateRequestError(&net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)})
		}}
	}}
	client := newTestClient(t, &scriptedDoer{}, reader)
	_, err := client.InspectRecord(t.Context(), mailbox.MessageCollection, "one")
	var transport *TransportError
	if !errors.Is(err, ErrReadTransport) || !errors.As(err, &transport) || transport.Reason() != "connection_reset" {
		t.Fatalf("error=%v", err)
	}
}

func TestReadRenewalFailuresKeepRetryableTimeouts(t *testing.T) {
	timeout := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ETIMEDOUT)}
	for _, test := range []struct {
		name      string
		cause     error
		retryable bool
	}{
		{name: "verification", cause: spacesdk.ErrVerification},
		{name: "network timeout", cause: &url.Error{Op: "Post", URL: "https://private-pds.example", Err: timeoutError{timeout}}, retryable: true},
		{name: "deadline", cause: context.DeadlineExceeded, retryable: true},
		{name: "reauthorization", cause: ErrReauthorizationRequired},
		{name: "http status", cause: errors.New("private-exchange-body")},
	} {
		t.Run(test.name, func(t *testing.T) {
			renewal := spacecredential.AcquisitionFailure("credential_validation", "check", http.StatusServiceUnavailable, test.cause)
			mid := redactReadTransportError(t.Context(), renewal)
			if strings.Contains(mid.Error(), "private") {
				t.Fatalf("private text kept: %q", mid.Error())
			}
			if test.retryable {
				// A renewal timeout during a read stays retryable, as before.
				if mid != ErrReadUnavailable {
					t.Fatalf("error=%v; want ErrReadUnavailable", mid)
				}
				return
			}
			first := redactAuthError("acquire read credential", renewal)
			for _, sentinel := range []error{ErrReadCredential, ErrReadTransport, ErrReadUnavailable, ErrReadResponseVerification, ErrSnapshotVerification, context.DeadlineExceeded, ErrReauthorizationRequired} {
				if errors.Is(first, sentinel) != errors.Is(mid, sentinel) {
					t.Errorf("errors.Is(%v): first acquisition %v, mid-read %v", sentinel, errors.Is(first, sentinel), errors.Is(mid, sentinel))
				}
			}
			var want, got *spacecredential.AcquisitionError
			if errors.As(first, &want) != errors.As(mid, &got) || want != nil && (got.Stage() != want.Stage() || got.HTTPStatus() != want.HTTPStatus()) {
				t.Fatalf("first=%v mid=%v", first, mid)
			}
		})
	}
}

type timeoutError struct{ error }

func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }
