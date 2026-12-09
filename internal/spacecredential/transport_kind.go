package spacecredential

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"syscall"
)

// TransportKind names a failed request's transport problem in fixed words,
// without host names or error text.
func TransportKind(err error) string {
	var dns *net.DNSError
	var record tls.RecordHeaderError
	var certificate *tls.CertificateVerificationError
	var alert tls.AlertError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var timeout net.Error
	var operation *net.OpError
	switch {
	case errors.Is(err, ErrCredentialClosed):
		return "credential_closed"
	case errors.Is(err, ErrCredentialExpired):
		return "credential_expired"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection_reset"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused"
	case errors.As(err, &dns):
		return "dns"
	case errors.As(err, &record), errors.As(err, &certificate), errors.As(err, &alert), errors.As(err, &authority), errors.As(err, &hostname):
		return "tls"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "eof"
	case errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.As(err, &operation):
		return "network"
	}
	return "other"
}
