package onboardingbroker

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/comail-atproto/space-host/internal/authorityv3"
)

const (
	// A staged account outlives the sign-in link and the OAuth state it serves.
	pendingAdmissionTTL = 2*flowTTL + time.Minute
	// maxPendingAdmissions bounds what visitors without a proven identity can
	// keep in memory. They never use a place of the account limit.
	maxPendingAdmissions = 1000
)

var errAdmissionNotStaged = errors.New("onboardingbroker: sign-in has no staged account")

// pendingAdmission is an account whose member has not signed in yet. It exists
// only in memory. Its OAuth runtime can ask for consent, and nothing else.
type pendingAdmission struct {
	admission Admission
	binding   authorityv3.Binding
	expires   time.Time
}

type pendingAdmissions struct {
	mu        sync.Mutex
	now       func() time.Time
	byDID     map[string]pendingAdmission
	preparing map[string]chan struct{}
}

func (p *pendingAdmissions) clock() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

// StageAdmission prepares a first sign-in for a DID that nobody has proven yet,
// so that the mailbox permissions and the identity proof fit in one consent.
// CommitAdmission stores the account after that consent. An account that is
// already admitted is returned as it is.
func (controller *AdmissionController) StageAdmission(ctx context.Context, did, handle, pdsOrigin string) (Account, error) {
	if controller == nil {
		return Account{}, errors.New("onboardingbroker: admission controller is required")
	}
	driver, ok := controller.runtimes.(*ExactOAuthDriver)
	if !ok {
		return controller.EnsureAdmission(ctx, did, handle, pdsOrigin)
	}
	candidate := Account{DID: did, Handle: handle, PDSOrigin: pdsOrigin, SpaceKey: "primary"}
	if validateAccount(candidate) != nil {
		return Account{}, errors.New("onboardingbroker: verified admission identity is invalid")
	}
	if _, admitted, err := controller.registry.Lookup(ctx, did); err != nil {
		return Account{}, err
	} else if admitted {
		return controller.EnsureAdmission(ctx, did, handle, pdsOrigin)
	}
	// Say that there is no free place before the member sees a consent screen.
	// Someone who already saw one can still finish or retry, up to the account limit.
	limit := controller.registry.signupLimit
	if controller.signups.holds(did, pdsOrigin) {
		limit = controller.registry.limit
	}
	if count, err := controller.registry.durableCount(ctx); err != nil {
		return Account{}, err
	} else if count >= limit {
		return Account{}, ErrAdmissionFull
	}

	admission, err := controller.newAdmission(candidate)
	if err != nil {
		return Account{}, err
	}
	staged := &controller.signups
	if account, ok, err := staged.claim(ctx, controller, driver, candidate); err != nil || ok {
		return account, err
	}
	// Preparing asks the network about a server that the visitor chose, so it
	// must not hold up anyone else.
	runtime, binding, err := controller.preparer.PrepareAdmission(ctx, admission)
	if err == nil && (runtime.Account != candidate || binding.Target != authorityTarget(admission)) {
		err = errors.New("onboardingbroker: prepared sign-in target mismatch")
	}
	staged.mu.Lock()
	defer staged.mu.Unlock()
	defer staged.unclaim(did)
	if err == nil {
		var added bool
		if added, err = driver.addRuntime(runtime, true); err == nil && !added {
			err = errors.New("onboardingbroker: sign-in is already prepared")
		}
	}
	if err != nil {
		controller.release(admission)
		return Account{}, err
	}
	staged.byDID[did] = pendingAdmission{admission, binding, staged.clock().Add(pendingAdmissionTTL)}
	controller.accounts.stage(candidate)
	return candidate, nil
}

// holds reports whether this DID has an unfinished sign-in at this PDS.
func (p *pendingAdmissions) holds(did, pdsOrigin string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	pending, ok := p.byDID[did]
	return ok && pending.admission.Account.PDSOrigin == pdsOrigin && p.clock().Before(pending.expires)
}

// claim finds a member's unfinished sign-in, or reserves their DID for a new one.
// Two starts of one DID cannot prepare at the same time.
func (p *pendingAdmissions) claim(ctx context.Context, controller *AdmissionController, driver *ExactOAuthDriver, account Account) (Account, bool, error) {
	for {
		p.mu.Lock()
		if p.byDID == nil {
			p.byDID, p.preparing = make(map[string]pendingAdmission), make(map[string]chan struct{})
		}
		if busy, ok := p.preparing[account.DID]; ok {
			p.mu.Unlock()
			select {
			case <-busy:
				continue
			case <-ctx.Done():
				return Account{}, false, ctx.Err()
			}
		}
		break
	}
	defer p.mu.Unlock()
	now := p.clock()
	var oldest *pendingAdmission
	for did, pending := range p.byDID {
		if !now.Before(pending.expires) || (did == account.DID && pending.admission.Account.PDSOrigin != account.PDSOrigin) {
			controller.dropStaged(driver, pending)
		} else if did != account.DID && (oldest == nil || pending.expires.Before(oldest.expires)) {
			oldest = &pending
		}
	}
	if pending, ok := p.byDID[account.DID]; ok {
		pending.expires = now.Add(pendingAdmissionTTL)
		p.byDID[account.DID] = pending
		return pending.admission.Account, true, nil
	}
	if len(p.byDID)+len(p.preparing) >= maxPendingAdmissions {
		if oldest == nil {
			return Account{}, false, errors.New("onboardingbroker: too many sign-ins start at once")
		}
		// Visitors who never finish may not keep new members out.
		controller.dropStaged(driver, *oldest)
	}
	p.preparing[account.DID] = make(chan struct{})
	return Account{}, false, nil
}

// unclaim runs with the lock held.
func (p *pendingAdmissions) unclaim(did string) {
	close(p.preparing[did])
	delete(p.preparing, did)
}

// CommitAdmission stores a staged account. Call it only after the account's own
// consent finished, because that is the first proof of who the member is.
func (controller *AdmissionController) CommitAdmission(ctx context.Context, account Account) error {
	if controller == nil {
		return errors.New("onboardingbroker: admission controller is required")
	}
	if active, ok := controller.accounts.Resolve(account.DID, ""); ok && active == account || account.PersonalMove {
		return nil
	}
	staged := &controller.signups
	staged.mu.Lock()
	defer staged.mu.Unlock()
	if active, ok := controller.accounts.Resolve(account.DID, ""); ok && active == account {
		return nil
	}
	pending, ok := staged.byDID[account.DID]
	driver, hasDriver := controller.runtimes.(*ExactOAuthDriver)
	if !ok || !hasDriver || pending.admission.Account != account {
		return errAdmissionNotStaged
	}
	if _, err := controller.registry.Admit(ctx, pending.admission); err != nil {
		return err
	}
	// The saved account now owns the runtime. If a later step fails, the next
	// sign-in finishes it through EnsureAdmission.
	driver.settleRuntime()
	delete(staged.byDID, account.DID)
	if _, err := controller.authority.AddBinding(pending.binding); err != nil {
		return err
	}
	_, err := controller.accounts.Add(account)
	return err
}

// unstage forgets an unfinished sign-in before another path admits its DID.
func (controller *AdmissionController) unstage(did string) {
	driver, ok := controller.runtimes.(*ExactOAuthDriver)
	if !ok {
		return
	}
	staged := &controller.signups
	staged.mu.Lock()
	for busy, ok := staged.preparing[did]; ok; busy, ok = staged.preparing[did] {
		staged.mu.Unlock()
		<-busy
		staged.mu.Lock()
	}
	defer staged.mu.Unlock()
	if pending, ok := staged.byDID[did]; ok {
		controller.dropStaged(driver, pending)
	}
}

// dropStaged runs with the staged lock held.
func (controller *AdmissionController) dropStaged(driver *ExactOAuthDriver, pending pendingAdmission) {
	account := pending.admission.Account
	driver.removeMailboxRuntime(account)
	controller.accounts.removeFingerprint(account)
	delete(controller.signups.byDID, account.DID)
	controller.release(pending.admission)
}

func (controller *AdmissionController) release(admission Admission) {
	if preparer, ok := controller.preparer.(admissionReleaser); ok {
		preparer.ReleaseAdmission(admission)
	}
}
