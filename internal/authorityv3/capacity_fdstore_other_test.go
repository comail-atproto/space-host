//go:build capacity && !linux

package authorityv3

import (
	"os/exec"
	"testing"
	"time"
)

type capacityFDStore struct{}

func capacityNewFDStore(t testing.TB) *capacityFDStore {
	t.Helper()
	t.Skip("FDSTORE crash capacity runs require Linux")
	return nil
}
func (*capacityFDStore) configure(t testing.TB, _ *exec.Cmd, _ bool) {
	t.Helper()
	t.Skip("FDSTORE requires Linux")
}
func (*capacityFDStore) sync(testing.TB)                   {}
func (*capacityFDStore) copyAt(time.Time) (bool, *float64) { return false, nil }
func capacityProcessGroup(*exec.Cmd)                       {}
func (*capacityProcess) kill(t testing.TB) capacityBrokerSummary {
	t.Helper()
	t.Skip("SIGKILL capacity runs require Linux")
	return capacityBrokerSummary{}
}
