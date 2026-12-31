package leftout

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestReportLogsChangesWithoutNamingTheMember(t *testing.T) {
	var log bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	const space = "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/space/email.atmos.calendar/primary"
	for _, count := range []int{0, 2, 2, 2, 0} {
		Report("calendar", space, count)
	}
	if lines := strings.Count(log.String(), "\n"); lines != 2 || !strings.Contains(log.String(), "count=2") || strings.Contains(log.String(), "did:") {
		t.Fatalf("log:\n%s", &log)
	}
}
