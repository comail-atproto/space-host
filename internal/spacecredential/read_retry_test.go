package spacecredential

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

// dropConnection closes the request's connection before any response bytes.
// reset sends a TCP reset; otherwise the client sees EOF.
func dropConnection(t *testing.T, response http.ResponseWriter, reset bool) {
	t.Helper()
	conn, _, err := response.(http.Hijacker).Hijack()
	if err != nil {
		t.Error(err)
		return
	}
	if tcp, ok := conn.(*net.TCPConn); ok && reset {
		_ = tcp.SetLinger(0)
	}
	_ = conn.Close()
}

func readRetryCredential(t *testing.T, server *httptest.Server, timeout time.Duration) (*Credential, *http.Request) {
	t.Helper()
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	client := server.Client()
	client.Timeout = timeout
	credential := &Credential{token: "synthetic", key: key, spaceURI: testSpaceURI, origin: server.URL,
		client: client, now: func() time.Time { return testNow }, expiresAt: testNow.Add(600 * time.Second)}
	request, err := http.NewRequest(http.MethodGet, server.URL+"/xrpc/com.atproto.space.listWriters?space="+spaceuri.Wire(testSpaceURI), nil)
	if err != nil {
		t.Fatal(err)
	}
	return credential, request
}

func TestReadRetriesOnceAfterDroppedConnection(t *testing.T) {
	for _, test := range []struct {
		name  string
		reset bool
	}{{name: "connection reset", reset: true}, {name: "eof"}} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			var signatures []string
			server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				signatures = append(signatures, request.Header.Get("Signature"))
				if calls.Add(1) == 1 {
					dropConnection(t, response, test.reset)
					return
				}
				response.WriteHeader(http.StatusOK)
			}))
			defer server.Close()
			credential, request := readRetryCredential(t, server, 5*time.Second)
			response, err := credential.Do(t.Context(), request, "com.atproto.space.listWriters")
			if err != nil {
				t.Fatalf("retry failed: %v", err)
			}
			_ = response.Body.Close()
			if calls.Load() != 2 || response.StatusCode != http.StatusOK {
				t.Fatalf("calls=%d status=%d", calls.Load(), response.StatusCode)
			}
			if signatures[0] == "" || signatures[1] == "" {
				t.Fatal("an attempt was sent without its signature")
			}
		})
	}
}

func TestReadRetryStopsAfterSecondDroppedConnection(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		dropConnection(t, response, true)
	}))
	defer server.Close()
	credential, request := readRetryCredential(t, server, 5*time.Second)
	_, err := credential.Do(t.Context(), request, "com.atproto.space.listWriters")
	if err == nil || calls.Load() != 2 {
		t.Fatalf("calls=%d error=%v", calls.Load(), err)
	}
	if !errors.Is(err, syscall.ECONNRESET) && !errors.Is(err, io.EOF) {
		t.Fatalf("second failure lost its cause: %v", err)
	}
}

func TestReadRetryDoesNotRepeatTimeouts(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		<-release
		response.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	defer close(release)
	credential, request := readRetryCredential(t, server, 100*time.Millisecond)
	_, err := credential.Do(t.Context(), request, "com.atproto.space.listWriters")
	var failed *url.Error
	if !errors.As(err, &failed) || !failed.Timeout() || calls.Load() != 1 {
		t.Fatalf("calls=%d error=%v", calls.Load(), err)
	}
}

func TestReadRetryNeverRepeatsWrites(t *testing.T) {
	reset := &url.Error{Op: "Post", URL: "https://pds.example", Err: &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}}
	write, err := http.NewRequest(http.MethodPost, "https://pds.example/xrpc/com.atproto.space.createRecord", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	if retryableReadReset(write, reset) {
		t.Fatal("a write would be sent twice")
	}
	read, _ := http.NewRequest(http.MethodGet, "https://pds.example/xrpc/com.atproto.space.getRecord", nil)
	if !retryableReadReset(read, reset) {
		t.Fatal("a read reset is not retried")
	}
	if retryableReadReset(read, errors.Join(io.ErrUnexpectedEOF)) {
		t.Fatal("a failure after the response started would be retried")
	}
}

func TestReadRetryStopsWhenCredentialEndsDuringFirstAttempt(t *testing.T) {
	for _, test := range []struct {
		name string
		end  func(*Credential, *atomic.Int64)
		want error
	}{
		{name: "closed", end: func(c *Credential, _ *atomic.Int64) { c.Close() }, want: ErrCredentialClosed},
		{name: "revoked", end: func(c *Credential, _ *atomic.Int64) {
			c.mu.Lock()
			c.revoked = true
			c.mu.Unlock()
		}, want: repository.ErrRevoked},
		{name: "expired", end: func(_ *Credential, elapsed *atomic.Int64) { elapsed.Store(int64(time.Hour)) }, want: ErrCredentialExpired},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			var elapsed atomic.Int64
			var credential *Credential
			server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				test.end(credential, &elapsed)
				dropConnection(t, response, true)
			}))
			defer server.Close()
			credential, request := readRetryCredential(t, server, 5*time.Second)
			credential.now = func() time.Time { return testNow.Add(time.Duration(elapsed.Load())) }
			_, err := credential.Do(t.Context(), request, "com.atproto.space.listWriters")
			if !errors.Is(err, test.want) || calls.Load() != 1 {
				t.Fatalf("calls=%d error=%v; want %v", calls.Load(), err, test.want)
			}
		})
	}
}
