package handlers

import (
	"time"

	"certharbor/acme"
	"certharbor/internal/clock"
)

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
