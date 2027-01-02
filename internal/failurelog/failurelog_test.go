package failurelog_test

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/failurelog"
	"github.com/comail-atproto/space-host/internal/outboundmetrics"
)

const (
	ref  = "4f1c09aa2b7d4e6f8a90b1c2d3e4f506"
	mark = "PRIVATE-MARK"
)

func capture(t *testing.T) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	log.SetOutput(&out)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(os.Stderr); log.SetFlags(log.LstdFlags) })
	return &out
}

func serve(r *http.Request, next http.HandlerFunc) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	failurelog.Handler("space-host", "v1.2.3", func(*http.Request) string { return "/calendar/*" }, next).ServeHTTP(w, r)
	return w
}

func answer(w http.ResponseWriter, status int, body string) {
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// The PDS refuses a write. The handler only says "unavailable", and the line
// still says what the PDS answered, without anything the PDS wrote.
func TestPDSFailureIsNamedWithoutItsText(t *testing.T) {
	var status atomic.Int64
	pds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		answer(w, int(status.Load()), `{"error":"`+mark+`","message":"`+mark+`"}`)
	}))
	defer pds.Close()
	client := &http.Client{Transport: outboundmetrics.Wrap(pds.URL, http.DefaultTransport)}
	for code, want := range map[int]string{
		429: "reason=rate_limited upstream_status=429", 500: "reason=pds_unavailable upstream_status=500",
		401: "reason=needs_reconnect upstream_status=401", 400: "reason=pds_error upstream_status=400",
		200: "reason=unknown ms=",
	} {
		out := capture(t)
		status.Store(int64(code))
		r := httptest.NewRequest("POST", "/calendar/events/"+mark+"?q="+mark, strings.NewReader(mark))
		r.Header.Set(failurelog.Header, ref)
		r.Header.Set("X-Comail-Account", "did:plc:abcdefghijklmnopqrstuvwx")
		w := serve(r, func(w http.ResponseWriter, r *http.Request) {
			call, _ := http.NewRequestWithContext(r.Context(), "POST", pds.URL+"/xrpc/com.atproto.space.applyWrites?repo="+mark, nil)
			if response, err := client.Do(call); err == nil {
				if call.Header.Get(failurelog.Header) != "" {
					t.Error("the request ID was sent to the PDS")
				}
				response.Body.Close()
			}
			answer(w, 503, `{"error":"unavailable"}`)
		})
		if w.Header().Get(failurelog.Header) != ref {
			t.Errorf("answer has ID %q", w.Header().Get(failurelog.Header))
		}
		line := strings.TrimSpace(out.String())
		if !strings.Contains(line, want) {
			t.Errorf("PDS %d: %s, want %s", code, line, want)
		}
		if !regexp.MustCompile(`^comail\.failure: v=1 ref=` + ref + ` app=space-host version=v1\.2\.3 method=POST route=/calendar/\* status=503 code=unavailable reason=[a-z_]+( upstream_status=\d{3})? ms=\d+$`).MatchString(line) {
			t.Errorf("line has an unknown shape: %s", line)
		}
	}
}

func TestPrivateTextNeverReachesTheLog(t *testing.T) {
	out := capture(t)
	r := func() *http.Request {
		r := httptest.NewRequest("POST", "/"+mark, nil)
		r.Header.Set(failurelog.Header, mark)
		r.Header.Set("Authorization", "Bearer "+mark)
		return r
	}
	serve(r(), func(w http.ResponseWriter, _ *http.Request) { answer(w, 500, `{"error":"`+mark+`"}`) })
	serve(r(), func(w http.ResponseWriter, _ *http.Request) { answer(w, 400, mark) })
	serve(r(), func(w http.ResponseWriter, r *http.Request) {
		failurelog.Because(r.Context(), failurelog.Reason(mark))
		answer(w, 503, "{}")
	})
	func() {
		defer func() { _ = recover() }()
		serve(r(), func(http.ResponseWriter, *http.Request) { panic(mark) })
	}()
	if strings.Count(out.String(), "comail.failure:") != 4 || strings.Contains(out.String(), mark) {
		t.Fatalf("log = %s", out)
	}
}

func TestNormalAnswersLeaveNoLine(t *testing.T) {
	out := capture(t)
	for _, status := range []int{200, 304, 401, 404, 501} {
		serve(httptest.NewRequest("GET", "/", nil), func(w http.ResponseWriter, _ *http.Request) { answer(w, status, "") })
	}
	ctx, cancel := context.WithCancel(context.Background())
	serve(httptest.NewRequest("GET", "/", nil).WithContext(ctx), func(w http.ResponseWriter, _ *http.Request) {
		cancel()
		answer(w, 503, "")
	})
	if out.Len() != 0 {
		t.Fatalf("log = %s", out)
	}
}

// Eight readers fetch a mailbox's parts. One gets a 429 and cancels the others.
func TestCancelledReadsKeepTheReason(t *testing.T) {
	out := capture(t)
	serve(httptest.NewRequest("GET", "/", nil), func(w http.ResponseWriter, r *http.Request) {
		failurelog.Answered(r.Context(), "pds", time.Now(), 429, nil)
		failurelog.Answered(r.Context(), "pds", time.Now(), 0, context.Canceled)
		answer(w, 429, `{"error":"rate_limited"}`)
	})
	if !strings.Contains(out.String(), "code=rate_limited reason=rate_limited upstream_status=429") {
		t.Fatalf("log = %s", out)
	}
}

// Inbox logs these for the account. An open tab asks for them all day.
func TestAccountThatMustReconnectLeavesNoLine(t *testing.T) {
	out := capture(t)
	for _, code := range []string{"PDSMoved", "ReauthorizationRequired", "authorization_required"} {
		serve(httptest.NewRequest("GET", "/", nil), func(w http.ResponseWriter, _ *http.Request) { answer(w, 409, `{"error":"`+code+`"}`) })
	}
	if out.Len() != 0 {
		t.Fatalf("log = %s", out)
	}
}

// Every word that Space Host answers with must be in the list.
func TestEveryErrorWordIsKnown(t *testing.T) {
	word := regexp.MustCompile(`(?:writeError|writeFailure|writeProblem)\(\w+, [^,\n]+, "([A-Za-z_]+)"`)
	words := map[string]bool{}
	for _, root := range []string{"..", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			source, err := os.ReadFile(path)
			for _, match := range word.FindAllSubmatch(source, -1) {
				words[string(match[1])] = true
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(words) < 30 {
		t.Fatalf("found only %d words", len(words))
	}
	for code := range words {
		out := capture(t)
		serve(httptest.NewRequest("GET", "/", nil), func(w http.ResponseWriter, _ *http.Request) { answer(w, 500, `{"error":"`+code+`"}`) })
		if strings.Contains(out.String(), "code=other") {
			t.Errorf("%q is not in codes", code)
		}
	}
}
