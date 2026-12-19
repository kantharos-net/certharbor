package handlers

import (
	"time"

	"certharbor/internal/clock"
)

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
