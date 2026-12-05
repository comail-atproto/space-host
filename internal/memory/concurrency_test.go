package memory

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
)

func TestConcurrentSessionsKeepCommitsAndReadsConsistent(t *testing.T) {
	ctx := context.Background()
	backend := NewBackend()
	repo := backend.OwnerSession(alice)
	target, err := repo.EnsureMailbox(ctx, alice, "primary")
	if err != nil {
		t.Fatal(err)
	}
	seed, err := repo.ApplyWrites(ctx, target, []repository.Write{
		{Action: repository.Create, Collection: mailbox.MessageStateCollection, RKey: "seed", Value: map[string]any{"seen": false}},
	})
	if err != nil {
		t.Fatal(err)
	}
	seedCID := seed.Results[0].CID
	reader := backend.SpaceCredentialSession("did:web:comail.at", target.SpaceURI)

	const writers = 8
	const perWriter = 16
	var group sync.WaitGroup
	group.Add(writers + 1)
	for writer := 0; writer < writers; writer++ {
		go func(writer int) {
			defer group.Done()
			for i := 0; i < perWriter; i++ {
				key := fmt.Sprintf("w%d-%d", writer, i)
				if _, err := repo.ApplyWrites(ctx, target, []repository.Write{
					{Action: repository.Create, Collection: mailbox.MessageStateCollection, RKey: key, Value: map[string]any{"writer": writer}},
				}); err != nil {
					t.Errorf("concurrent write failed: %v", err)
					return
				}
				if _, err := reader.ListRecords(ctx, target, mailbox.MessageStateCollection); err != nil {
					t.Errorf("concurrent read failed: %v", err)
					return
				}
			}
		}(writer)
	}
	go func() {
		defer group.Done()
		for i := 0; i < perWriter; i++ {
			record, err := repo.GetRecord(ctx, target, mailbox.MessageStateCollection, "seed")
			if err != nil {
				t.Errorf("seed read failed: %v", err)
				return
			}
			if record.CID != seedCID {
				t.Errorf("seed CID changed under concurrent writes: %s != %s", record.CID, seedCID)
				return
			}
		}
	}()
	group.Wait()

	records, err := repo.ListRecords(ctx, target, mailbox.MessageStateCollection)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != writers*perWriter+1 {
		t.Fatalf("lost writes: have %d records, want %d", len(records), writers*perWriter+1)
	}
	settled, err := reader.GetRecord(ctx, target, mailbox.MessageStateCollection, "seed")
	if err != nil {
		t.Fatal(err)
	}
	if settled.CID != seedCID {
		t.Fatalf("space credential observed a drifting seed CID: %s != %s", settled.CID, seedCID)
	}
}
