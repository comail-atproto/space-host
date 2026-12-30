package onboardingbroker

import (
	"errors"
	"sort"
	"sync"
)

// AccountDirectory owns the bounded set of complete account targets admitted
// to one broker process. A DID may be added idempotently and its advisory
// handle may change, but its provider or Space cannot be mutated in place;
// migration must retire the old account before admitting a replacement.
type AccountDirectory struct {
	mu            sync.RWMutex
	limit         int
	byDID         map[string]Account
	byFingerprint map[string]Account
}

func NewAccountDirectory(accounts []Account, limits ...int) (*AccountDirectory, error) {
	limit, err := AccountLimit(limits...)
	if err != nil {
		return nil, err
	}
	if len(accounts) > limit {
		return nil, errors.New("onboardingbroker: account directory exceeds safety bound")
	}
	directory := &AccountDirectory{limit: limit,
		byDID:         make(map[string]Account, len(accounts)),
		byFingerprint: make(map[string]Account, len(accounts)),
	}
	for _, account := range accounts {
		if _, err := directory.Add(account); err != nil {
			return nil, err
		}
	}
	return directory, nil
}

// Add records an account's exact target. Repeating it has no effect.
// A handle update keeps state tied to the same DID, provider and Space.
// Changes to the target require a separate migration.
func (directory *AccountDirectory) Add(account Account) (bool, error) {
	if directory == nil || validateAccount(account) != nil {
		return false, errors.New("onboardingbroker: account directory target is invalid")
	}
	directory.mu.Lock()
	defer directory.mu.Unlock()
	if directory.byDID == nil {
		directory.byDID = make(map[string]Account)
	}
	if directory.byFingerprint == nil {
		directory.byFingerprint = make(map[string]Account)
	}
	if existing, ok := directory.byDID[account.DID]; ok {
		if existing == account {
			return false, nil
		}
		if accountFingerprint(existing) == accountFingerprint(account) {
			directory.byDID[account.DID] = account
			directory.byFingerprint[accountFingerprint(account)] = account
			return true, nil
		}
		return false, errors.New("onboardingbroker: admitted account target is immutable")
	}
	if len(directory.byDID) >= directory.limit {
		return false, errors.New("onboardingbroker: account directory exceeds safety bound")
	}
	fingerprint := accountFingerprint(account)
	// An account waiting for its first sign-in already has its fingerprint here.
	if staged, duplicate := directory.byFingerprint[fingerprint]; duplicate && staged != account {
		return false, errors.New("onboardingbroker: duplicate account fingerprint")
	}
	directory.byDID[account.DID] = account
	directory.byFingerprint[fingerprint] = account
	return true, nil
}

// stage lets a sign-in find an account that is not admitted yet. Only its exact
// fingerprint finds it, never its DID.
func (directory *AccountDirectory) stage(account Account) {
	directory.mu.Lock()
	defer directory.mu.Unlock()
	directory.byFingerprint[accountFingerprint(account)] = account
}

func (directory *AccountDirectory) Resolve(did, handle string) (Account, bool) {
	if directory == nil {
		return Account{}, false
	}
	directory.mu.RLock()
	defer directory.mu.RUnlock()
	account, ok := directory.byDID[did]
	if !ok || (handle != "" && account.Handle != handle) {
		return Account{}, false
	}
	return account, true
}

func (directory *AccountDirectory) ResolveFingerprint(fingerprint string) (Account, bool) {
	if directory == nil {
		return Account{}, false
	}
	directory.mu.RLock()
	defer directory.mu.RUnlock()
	account, ok := directory.byFingerprint[fingerprint]
	return account, ok
}

func (directory *AccountDirectory) Snapshot() []Account {
	if directory == nil {
		return nil
	}
	directory.mu.RLock()
	accounts := make([]Account, 0, len(directory.byDID))
	for _, account := range directory.byDID {
		accounts = append(accounts, account)
	}
	directory.mu.RUnlock()
	sort.Slice(accounts, func(left, right int) bool { return accounts[left].DID < accounts[right].DID })
	return accounts
}

// AccountDirectory exposes verified admission targets to other resource
// runtimes without granting them access to mailbox OAuth sessions.
func (h *Handler) AccountDirectory() *AccountDirectory { return h.directory }

func (directory *AccountDirectory) Count() int {
	if directory == nil {
		return 0
	}
	directory.mu.RLock()
	defer directory.mu.RUnlock()
	return len(directory.byDID)
}
