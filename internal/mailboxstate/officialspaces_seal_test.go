package mailboxstate

import (
	"encoding/hex"
	"testing"
)

func largeSealState() *ReducedSourceState {
	state := &ReducedSourceState{messages: make([]MessageVersion, 2000), messageStates: make([]ReducedState, 2000)}
	for i := range state.messages {
		state.messages[i].RKey = "sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		state.messages[i].Record.Type = "email.atmos.message"
	}
	return state
}

func TestReducedSourceSealEncoding(t *testing.T) {
	state := largeSealState()
	seal := state.snapshotSeal()
	if hex.EncodeToString(seal[:]) != "dd6da028bcf2309aa2e544a20a7466149fec297a21437069f3411d1f47771e85" {
		t.Fatal("seal encoding changed")
	}
}

func BenchmarkReducedSourceSeal(b *testing.B) {
	state := largeSealState()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = state.snapshotSeal()
	}
}
