package handlers

import (
	"os/exec"
	"time"

	"certharbor/acme"
	"certharbor/internal/clock"
	datastore "certharbor/internal/store"
)

// SetStore replaces the database-backed data store. Tests are the only
// caller. It does not affect AuthStore (SetAuthStore) or DB().
func (h *Handler) SetStore(s datastore.Store) { h.data = s }

// dataStore returns the injected store, or the certharbor/db adapter over h.db so a
// Handler built without SetStore behaves exactly as before.
func (h *Handler) dataStore() datastore.Store {
	if h.data != nil {
		return h.data
	}
	return datastore.NewDB(h.db)
}

// hasStore reports whether any data store is available: an injected one or a
// non-nil database handle.
func (h *Handler) hasStore() bool { return h.data != nil || h.db != nil }

// commandContext is the exec seam for every subprocess the handlers launch
// (pg_dump, health probes, admin console). Tests swap it for a helper-process
// fake; such tests must not use t.Parallel.
var commandContext = exec.CommandContext

// SetIssuer replaces the ACME issuer. Tests are the only caller.
func (h *Handler) SetIssuer(i acme.Issuer) { h.issuer = i }

// issuerOrDefault returns the injected issuer, or the lego-backed default so a
// Handler built without SetIssuer behaves exactly as before.
func (h *Handler) issuerOrDefault() acme.Issuer {
	if h.issuer != nil {
		return h.issuer
	}
	return acme.DefaultIssuer{}
}

// SetClock replaces the wall clock. Tests are the only caller.
func (h *Handler) SetClock(c clock.Clock) { h.clock = c }

// now reads the injected clock, falling back to the system clock so a Handler
// built without SetClock behaves exactly as before.
func (h *Handler) now() time.Time {
	if h.clock != nil {
		return h.clock.Now()
	}
	return time.Now()
}
