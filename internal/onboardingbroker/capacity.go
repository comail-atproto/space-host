package onboardingbroker

import (
	"context"
	"net/http"
)

func (h *Handler) handleCapacity(w http.ResponseWriter, r *http.Request) {
	if !h.authorized(r.Header.Get("Authorization")) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="comail-onboarding"`)
		writeProblem(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	includeAccounts := r.URL.Query().Get("include") == "accounts"
	result := struct {
		Version      int       `json:"version"`
		Used         int       `json:"used"`
		Limit        int       `json:"limit"`
		AdmittedDIDs *[]string `json:"admittedDIDs,omitempty"`
	}{Version: 1, Limit: MaxExplicitAccounts}
	var dids []string
	if h.admitter == nil {
		var accounts []Account
		if includeAccounts {
			accounts = h.directory.Snapshot()
		}
		result.Used = h.directory.Count()
		result.Limit = h.directory.limit
		if includeAccounts {
			dids = make([]string, 0, len(accounts))
			for _, account := range accounts {
				dids = append(dids, account.DID)
			}
		}
	} else {
		controller, ok := h.admitter.(*AdmissionController)
		if !ok {
			writeProblem(w, http.StatusServiceUnavailable, "admission capacity unavailable")
			return
		}
		count, err := controller.registry.durableCount(r.Context())
		if err != nil {
			writeProblem(w, http.StatusServiceUnavailable, "admission capacity unavailable")
			return
		}
		result.Used = count
		var admissions []Admission
		if includeAccounts {
			admissions, err = controller.registry.Snapshot(r.Context())
			if err != nil {
				writeProblem(w, http.StatusServiceUnavailable, "admission capacity unavailable")
				return
			}
			result.Used = len(admissions)
		}
		// Group mailboxes can go past the signup limit. Inbox rejects a count
		// above the limit, so report a full host instead.
		result.Limit = max(controller.registry.signupLimit, result.Used)
		if includeAccounts {
			dids = make([]string, 0, len(admissions))
			for _, admission := range admissions {
				dids = append(dids, admission.Account.DID)
			}
		}
	}
	if includeAccounts {
		result.AdmittedDIDs = &dids
	}
	writeJSON(w, http.StatusOK, result)
}

// AdmittedAccounts returns the durable admission count without reading the
// vault, so each metrics scrape stays cheap. It is the count this process saw
// at startup or at its latest admission. A second broker on the same vault
// would not see the other's admissions here until it admits one itself.
func (h *Handler) AdmittedAccounts() int {
	if controller, ok := h.admitter.(*AdmissionController); ok {
		return int(controller.registry.count.Load())
	}
	return h.directory.Count()
}

// AdmissionLimit returns the count from which new people wait.
func (h *Handler) AdmissionLimit() int {
	if controller, ok := h.admitter.(*AdmissionController); ok {
		return controller.registry.signupLimit
	}
	return h.directory.limit
}

// DeferredAccounts returns how many saved accounts startup left out and nobody
// has restored since.
func (h *Handler) DeferredAccounts() int {
	if controller, ok := h.admitter.(*AdmissionController); ok {
		return controller.deferredCount()
	}
	return 0
}

// RetryDeferredAccounts tries to restore those accounts once.
func (h *Handler) RetryDeferredAccounts(ctx context.Context) {
	if controller, ok := h.admitter.(*AdmissionController); ok {
		controller.RetryDeferred(ctx)
	}
}
