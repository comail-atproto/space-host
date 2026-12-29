package dropbat

import (
	"errors"
	"net/http"
	"testing"

	"github.com/comail-atproto/space-host/internal/repository"
)

func TestVersionChangesWithTheDrive(t *testing.T) {
	pds := &fakePDS{private: map[string]map[string]string{FileCollection: {"3aaaaaaaaaaa2": fileRecord(t, "plan.txt", "plan")}}, shared: map[string]map[string]string{}}
	reader := testReader(t, pds)
	version := func() string {
		t.Helper()
		value, err := reader.Version(t.Context(), signedDoer{changes: true}, true)
		if err != nil || len(value) != 64 {
			t.Fatal(value, err)
		}
		return value
	}
	last := version()
	if version() != last {
		t.Fatal("the version changed without a change")
	}
	for name, change := range map[string]func(){
		"a private file": func() { pds.private[FileCollection]["3aaaaaaaaaab2"] = fileRecord(t, "new.txt", "new") },
		"a public file":  func() { pds.commit++ },
		"a shared file":  func() { pds.shared["3aaaaaaaaaac2-secret"] = map[string]string{} },
		"no Space":       func() { pds.noSpace = true },
	} {
		change()
		next := version()
		if next == last {
			t.Fatal("not seen:", name)
		}
		last, pds.noSpace = next, false
		last = version()
	}
	pds.requests = nil
	if version(); len(pds.requests) != 3 {
		t.Fatal("a check costs more than three requests", pds.requests)
	}
}

func TestVersionSaysWhyItCannotTell(t *testing.T) {
	for name, test := range map[string]struct {
		answer func(http.ResponseWriter)
		want   error
	}{
		"old server":    {func(w http.ResponseWriter) { problem(w, http.StatusNotImplemented, "MethodNotImplemented") }, ErrUnavailable},
		"no revision":   {func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{"commit":{}}`)) }, ErrUnavailable},
		"no permission": {func(w http.ResponseWriter) { problem(w, http.StatusForbidden, "ScopeMissingError") }, ErrNotConnected},
	} {
		pds := &fakePDS{fail: map[string]func(http.ResponseWriter){"com.atproto.space.getLatestCommit": test.answer}}
		if _, err := testReader(t, pds).Version(t.Context(), signedDoer{}, false); !errors.Is(err, test.want) {
			t.Fatal(name, err)
		}
	}
	pds := &fakePDS{fail: map[string]func(http.ResponseWriter){"com.atproto.sync.getLatestCommit": func(w http.ResponseWriter) { w.WriteHeader(http.StatusTooManyRequests) }}}
	if _, err := testReader(t, pds).Version(t.Context(), signedDoer{}, false); repository.RateLimit(err) == nil {
		t.Fatal("rate limit", err)
	}
}
