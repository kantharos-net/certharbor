package handlers

import (
	"context"
	"errors"
	"strings"
	"testing"

	"certharbor/config"
	"certharbor/internal/testutil"
	"certharbor/models"
)

func TestSetMailer_ResetLinkGoesThroughInjectedMailer(t *testing.T) {
	h := newMinimalHandler(&config.Config{})
	m := &testutil.FakeMailer{}
	h.SetMailer(m)

	// Zero settings: with no SMTP host the default path would fail to dial, so
	// success proves the injected mailer was used.
	link := "https://ca.example.com/reset-password?token=abc"
	if err := h.sendResetMail(context.Background(), &models.NotificationSettings{}, "user@example.com", link); err != nil {
		t.Fatalf("sendResetMail: %v", err)
	}

	sent := m.Sent()
	if len(sent) != 1 {
		t.Fatalf("sent %d messages, want 1", len(sent))
	}
	if len(sent[0].To) != 1 || sent[0].To[0] != "user@example.com" {
		t.Errorf("recipients = %v", sent[0].To)
	}
	if !strings.Contains(sent[0].Body, link) {
		t.Errorf("body does not contain the reset link: %q", sent[0].Body)
	}
	if sent[0].Subject == "" {
		t.Error("empty subject")
	}
}

func TestSetMailer_PropagatesSendError(t *testing.T) {
	h := newMinimalHandler(&config.Config{})
	want := errors.New("smtp down")
	h.SetMailer(&testutil.FakeMailer{Err: want})

	err := h.sendResetMail(context.Background(), &models.NotificationSettings{}, "user@example.com", "https://x/reset")
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
}
