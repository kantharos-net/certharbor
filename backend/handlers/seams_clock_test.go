package handlers

import (
	"testing"
	"time"

	"certharbor/config"
	"certharbor/internal/clock"
)

// The expiry here is an hour out by the real clock, so the validation can only
// fail if CreateTemporaryUser reads the injected clock.
func TestSetClock_CreateTemporaryUserValidatesAgainstInjectedTime(t *testing.T) {
	h := newMinimalHandler(&config.Config{})
	h.SetClock(clock.NewFake(time.Now().Add(24 * time.Hour)))

	_, err := h.CreateTemporaryUser(nil, "admin", "viewer", "", time.Now().Add(time.Hour))
	if err == nil {
		t.Fatal("expected a validation error: expiry is in the past for the injected clock")
	}
}

func TestHandlerNow_DefaultsToSystemClock(t *testing.T) {
	h := newMinimalHandler(&config.Config{})
	if d := time.Since(h.now()); d < 0 || d > time.Minute {
		t.Fatalf("default now() is %v off the system clock", d)
	}
}
