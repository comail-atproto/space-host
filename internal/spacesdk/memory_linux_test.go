package spacesdk

import (
	"errors"
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

func TestWorkerWithExecutableMemoryDenied(t *testing.T) {
	const child = "COMAIL_TEST_SPACES_MDWE_CHILD"
	if os.Getenv(child) != "1" {
		// The protection is inherited by child processes and cannot be cleared.
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestWorkerWithExecutableMemoryDenied$", "-test.v")
		cmd.Env = append(os.Environ(), child+"=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("SDK worker failed with executable memory denied: %v\n%s", err, output)
		}
		return
	}
	if err := unix.Prctl(unix.PR_SET_MDWE, unix.PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0); err != nil {
		if errors.Is(err, unix.EINVAL) {
			t.Skip("kernel does not support executable memory protection")
		}
		t.Fatal(err)
	}
	input := privateReadInput(t)
	input["action"] = "encapsulate"
	var output struct{ Header string }
	if err := Call(t.Context(), input, nil, &output); err != nil {
		t.Fatal(err)
	}
	if output.Header == "" {
		t.Fatal("SDK did not generate a key share")
	}
}
