package officialspaces

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

// AtmailStorePinnedEpoch pins the private Atmail store read profile separately
// from the mailbox delivery epoch so each Space accepts only its own collections.
const AtmailStorePinnedEpoch = "spaces-alpha-20261124-atmail-store-v1"

const atmailStoreRecordLimit = 1000

// AtmailStoredItem is one validated (mail, state) pair read from the owner's
// private network.atmail.store Space.
type AtmailStoredItem struct {
	RecordKey string
	MailCID   string
	StateCID  string
	Mail      atmail.StoredMail
	State     atmail.StoredState
}

// AtmailStoreRead holds validated retained items and deletion suppression keys.
type AtmailStoreRead struct {
	Items       []AtmailStoredItem
	DeletedKeys map[string]bool
	Invalid     int
}

// AtmailStore reads and verifies retained Atmail items from the owner's
// private network.atmail.store Space.
type AtmailStore struct {
	client *Client
}

// NewAtmailStore constructs a verified reader for the owner's Atmail store Space.
func NewAtmailStore(config AtmailMailboxConfig, reader CredentialSource) (*AtmailStore, error) {
	owner, err := spacecredential.ParseAtmailStoreSpaceURI(config.SpaceURI)
	if err != nil || config.Epoch != AtmailStorePinnedEpoch || reader == nil || config.RepoSigningKeys == nil {
		return nil, repository.ErrTarget
	}
	origin, err := cleanOrigin(config.Origin, config.AllowHTTP)
	if err != nil {
		return nil, repository.ErrTarget
	}
	target := Target{Origin: origin, SpaceURI: config.SpaceURI, RepoDID: owner, Epoch: config.Epoch}
	return &AtmailStore{client: &Client{origin: origin, target: target, reader: reader, repoKeys: config.RepoSigningKeys}}, nil
}

// ReadStore reads and verifies all retained mail and state records in the
// owner's store Space. An absent repository (before first retention) returns
// an empty result without error.
func (s *AtmailStore) ReadStore(ctx context.Context) (AtmailStoreRead, error) {
	if s == nil || s.client == nil {
		return AtmailStoreRead{}, repository.ErrTarget
	}
	result := AtmailStoreRead{DeletedKeys: map[string]bool{}}
	owner := s.client.target.RepoDID
	type mailEntry struct {
		cid  string
		mail atmail.StoredMail
	}
	type stateEntry struct {
		cid   string
		state atmail.StoredState
	}
	mails := map[string]mailEntry{}
	states := map[string]stateEntry{}
	err := s.client.withReader(ctx, func(reader ScopedDoer) error {
		readCollection := func(collection string, handle func(rkey, cidStr string, raw []byte) error) error {
			records, err := s.client.inspectRecords(ctx, reader, collection, true, atmailStoreRecordLimit)
			if err != nil {
				if errors.Is(err, repository.ErrNotFound) {
					return nil
				}
				return err
			}
			for _, record := range records {
				body, err := s.client.readRecordValue(ctx, reader, record.Collection, record.RKey)
				if errors.Is(err, spacecredential.ErrReadResponseLimit) {
					return ErrAtmailReadLimit
				}
				if err != nil {
					return err
				}
				if body.Record.CID != record.CID {
					return ErrSourceChanged
				}
				value, err := atdata.UnmarshalCBOR(body.Record.Value)
				if err != nil {
					return ErrSnapshotVerification
				}
				id, _, err := atmail.CID(value)
				if err != nil || id.String() != record.CID {
					return ErrSnapshotVerification
				}
				raw, err := json.Marshal(value)
				if err != nil {
					return ErrSnapshotVerification
				}
				if err := handle(record.RKey, record.CID, raw); err != nil {
					return err
				}
			}
			return nil
		}
		if err := readCollection(atmail.RetentionCollection, func(rkey, _ string, raw []byte) error {
			marker, err := atmail.ReadRetentionMarker(owner, rkey, raw)
			if err != nil {
				result.Invalid++
				return nil
			}
			if marker.Status == "deleted" {
				result.DeletedKeys[rkey] = true
			}
			return nil
		}); err != nil {
			return err
		}
		if err := readCollection(atmail.MailCollection, func(rkey, cidStr string, raw []byte) error {
			mail, err := atmail.ReadStoredMail(owner, rkey, raw)
			if err != nil {
				result.Invalid++
				return nil
			}
			mails[rkey] = mailEntry{cid: cidStr, mail: mail}
			return nil
		}); err != nil {
			return err
		}
		if err := readCollection(atmail.StateCollection, func(rkey, cidStr string, raw []byte) error {
			state, err := atmail.ReadStoredState(rkey, raw)
			if err != nil {
				result.Invalid++
				return nil
			}
			states[rkey] = stateEntry{cid: cidStr, state: state}
			return nil
		}); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return AtmailStoreRead{}, err
	}
	for rkey, m := range mails {
		if result.DeletedKeys[rkey] {
			continue
		}
		st, ok := states[rkey]
		if !ok {
			result.Invalid++
			continue
		}
		result.Items = append(result.Items, AtmailStoredItem{
			RecordKey: rkey,
			MailCID:   m.cid,
			StateCID:  st.cid,
			Mail:      m.mail,
			State:     st.state,
		})
	}
	sort.Slice(result.Items, func(i, j int) bool {
		ti := itemSortTime(result.Items[i])
		tj := itemSortTime(result.Items[j])
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return result.Items[i].RecordKey > result.Items[j].RecordKey
	})
	return result, nil
}

func itemSortTime(item AtmailStoredItem) time.Time {
	if item.Mail.Received != nil {
		return item.Mail.Received.ReceivedAt
	}
	if item.State.SentAt != nil {
		return *item.State.SentAt
	}
	return item.Mail.StoredAt
}
