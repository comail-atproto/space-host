package spacecredential

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
)

type timeoutError struct{}

func (timeoutError) Error() string   { return "private-host timed out" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// A network failure in the credential steps names a fixed kind of failure, so
// an operator can tell a down PDS from a refused or misconfigured one.
func TestNetworkFailureNamesTheTransportKind(t *testing.T) {
	for want, cause := range map[string]error{
		"connection_refused": &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)},
		"connection_reset":   &net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ECONNRESET)},
		"dns":                &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "private.example"}},
		"timeout":            &net.OpError{Op: "dial", Err: timeoutError{}},
		"network":            &net.OpError{Op: "dial", Err: errors.New("private")},
		"other":              context.Canceled,
	} {
		failure := AcquisitionFailure("credential_delegation", "network", 0, cause)
		var acquisition *AcquisitionError
		if !errors.As(failure.(*AcquisitionError).Redacted(errors.New("public")), &acquisition) || acquisition.Transport() != want {
			t.Errorf("%v: transport=%q; want %q", cause, acquisition.Transport(), want)
		}
	}
	if kind := AcquisitionFailure("credential_exchange", "http_status", 400, errors.New("x")).(*AcquisitionError).Transport(); kind != "" {
		t.Errorf("non-network failure transport=%q", kind)
	}
}
