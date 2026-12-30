package onboardingbroker

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"sync"

	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/authvault"
)

const movePrefix = "mailbox-moves/"

var errMove = errors.New("onboardingbroker: mailbox move unavailable")

// Keep the original admission as the durable identity across successive moves.
type mailboxMove struct {
	Original string `json:"original"`
	Origin   string `json:"origin"`
	ID       string `json:"id"`
}

func (m mailboxMove) admission(base Admission) (Admission, error) {
	a := base.Account
	id, err := hex.DecodeString(m.ID)
	if err != nil || len(id) != 16 || hex.EncodeToString(id) != m.ID || accountFingerprint(a) != m.Original ||
		a.GroupMail || a.SpaceKey != "primary" || base.Provider != (ProviderCertification{}) {
		return Admission{}, errMove
	}
	a.PersonalMove = true
	a.PreviousPDSOrigin, a.PDSOrigin, a.MailboxReplacementID = a.PDSOrigin, m.Origin, m.ID
	if validateAccount(a) != nil {
		return Admission{}, errMove
	}
	prefix := "/oauth/client/" + m.ID
	return Admission{Account: a, ProvisioningMetadataPath: prefix + "/provision.json", SteadyMetadataPath: prefix + "/steady.json"}, nil
}

// MailboxMoves restores only moves tied to the same durable admission.
func (r *AdmissionRegistry) MailboxMoves(ctx context.Context, admissions []Admission) (map[string]Admission, error) {
	rows, err := r.store.ListRecords(ctx, movePrefix)
	if err != nil {
		return nil, err
	}
	result := make(map[string]Admission, len(rows))
	if len(rows) == 0 {
		return result, nil
	}
	for _, base := range admissions {
		data, ok := rows[movePrefix+admissionKey(base.Account.DID)]
		if !ok {
			continue
		}
		var m mailboxMove
		if decodeRecord(data, &m) != nil {
			return nil, errMove
		}
		a, err := m.admission(base)
		if err != nil {
			return nil, err
		}
		result[a.Account.DID] = a
	}
	if len(result) != len(rows) {
		return nil, errMove
	}
	return result, nil
}

type pendingMove struct {
	from      Account
	move      mailboxMove
	admission Admission
	binding   authorityv3.Binding
}

type mailboxMoves struct {
	mu      sync.RWMutex
	verify  func(context.Context, Account) error
	active  map[string]Admission
	pending map[string]pendingMove
}

func (c *AdmissionController) moveTarget(did string) (Admission, bool) {
	c.moves.mu.RLock()
	defer c.moves.mu.RUnlock()
	a, ok := c.moves.active[did]
	return a, ok
}

// Stage only the OAuth runtime. Mail delivery and submission keep the old
// target until redemption proves access to the new mailbox.
func (c *AdmissionController) beginMove(ctx context.Context, did, origin string) (Account, error) {
	driver, ok := c.runtimes.(*ExactOAuthDriver)
	if !ok || c.moves.verify == nil {
		return Account{}, errMove
	}
	if _, manual := c.mailboxReplacements[did]; manual {
		return Account{}, errMove
	}
	// DNS failure can leave a saved admission without an active runtime.
	base, found, err := c.registry.Lookup(ctx, did)
	if err != nil || !found {
		return Account{}, errMove
	}
	from := base.Account
	if moved, ok := c.moveTarget(did); ok {
		from = moved.Account
	}
	var id [16]byte
	rand.Read(id[:])
	m := mailboxMove{accountFingerprint(base.Account), origin, hex.EncodeToString(id[:])}
	a, err := m.admission(base)
	if err != nil || c.moves.verify(ctx, a.Account) != nil {
		return Account{}, errMove
	}
	if origin == from.PDSOrigin {
		return c.EnsureAdmission(ctx, did, "", origin)
	}
	if staged, ok := c.pendingMailbox(did, origin); ok {
		return staged, nil
	}
	runtime, binding, err := c.preparer.PrepareAdmission(ctx, a)
	if err != nil || runtime.Account != a.Account || binding.Target != authorityTarget(a) {
		return Account{}, errMove
	}
	// The current runtime already serves metadata for the original grant.
	runtime.PreviousSteadyMetadata = nil
	c.moves.mu.Lock()
	defer c.moves.mu.Unlock()
	if current, ok := c.accounts.Resolve(from.DID, ""); ok && current != from {
		return Account{}, errMove
	}
	previous, exists := c.moves.pending[from.DID]
	if exists && previous.move.Origin == origin {
		return previous.admission.Account, nil
	}
	if exists {
		driver.removeMailboxRuntime(previous.admission.Account)
		c.accounts.removeFingerprint(previous.admission.Account)
		delete(c.moves.pending, from.DID)
	}
	if added, err := driver.addRuntime(runtime, true); err != nil || !added {
		return Account{}, errMove
	}
	c.moves.pending[from.DID] = pendingMove{from, m, a, binding}
	c.accounts.mu.Lock()
	c.accounts.byFingerprint[accountFingerprint(a.Account)] = a.Account
	c.accounts.mu.Unlock()
	return a.Account, nil
}

func (d *AccountDirectory) removeFingerprint(account Account) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.byFingerprint, accountFingerprint(account))
}

func (c *AdmissionController) pendingMailbox(did, origin string) (Account, bool) {
	c.moves.mu.RLock()
	defer c.moves.mu.RUnlock()
	p, ok := c.moves.pending[did]
	return p.admission.Account, ok && p.move.Origin == origin
}

func (c *AdmissionController) finishMove(ctx context.Context, account Account, name string, confirmation, ready []byte) (authorityv3.Target, error) {
	mux, ok := c.authority.(*authorityv3.Multiplexer)
	driver, hasDriver := c.runtimes.(*ExactOAuthDriver)
	if !hasDriver || !ok || c.moves.verify == nil || c.moves.verify(ctx, account) != nil {
		return authorityv3.Target{}, errMove
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.moves.mu.Lock()
	defer c.moves.mu.Unlock()
	p, ok := c.moves.pending[account.DID]
	if !ok || p.admission.Account != account {
		return authorityv3.Target{}, errMove
	}
	old := authorityTarget(Admission{Account: p.from})
	data, err := json.Marshal(p.move)
	if err != nil {
		return authorityv3.Target{}, err
	}
	err = mux.MoveBinding(old, p.binding, func() error {
		return c.registry.store.UpdateRecords(ctx, func(tx *authvault.RecordTransaction) error {
			// Recheck the exact grant after network I/O and consume the
			// browser confirmation in the same transaction as the new route.
			session, err := tx.Get(readyRecordName(accountRecordSubject(account)))
			if err != nil || !bytes.Equal(session, ready) {
				return errMove
			}
			saved, err := tx.Get(name)
			if err != nil || !bytes.Equal(saved, confirmation) {
				return errMove
			}
			if err := tx.Delete(name); err != nil {
				return err
			}
			return tx.Set(movePrefix+admissionKey(account.DID), data)
		})
	})
	if err != nil {
		return authorityv3.Target{}, err
	}
	c.moves.active[account.DID] = p.admission
	delete(c.moves.pending, account.DID)
	c.accounts.mu.Lock()
	delete(c.accounts.byFingerprint, accountFingerprint(p.from))
	c.accounts.byDID[account.DID] = account
	c.accounts.mu.Unlock()
	driver.removeMailboxRuntime(p.from)
	officialspaces.Forget(movedAwayScope(p.from, account))
	return p.binding.Target, nil
}

// movedAwayScope names what the member left behind. After a PDS move every
// Space on the old PDS is gone; on the same PDS only the old mailbox is.
func movedAwayScope(from, to Account) officialspaces.ForgetScope {
	if from.PDSOrigin != to.PDSOrigin {
		return officialspaces.ForgetScope{DID: from.DID, Origin: from.PDSOrigin}
	}
	return officialspaces.ForgetScope{DID: from.DID, SpaceURI: "at://" + from.DID + "/space/email.atmos.mailbox/" + from.SpaceKey}
}
