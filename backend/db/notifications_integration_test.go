//go:build integration

package db

import (
	"context"
	"testing"

	"certharbor/models"
)

func TestNotificationSettings_DefaultsRoundTripAndFallbacks(t *testing.T) {
	d := openFullDB(t)
	ctx := context.Background()

	if err := InitNotificationSchema(d); err != nil {
		t.Fatalf("InitNotificationSchema repeat: %v", err)
	}
	def, err := GetNotificationSettings(ctx, d)
	if err != nil {
		t.Fatalf("GetNotificationSettings: %v", err)
	}
	if def.ExpiryDays != 30 || def.SMTPPort != 587 || def.SMTPSecurity != "starttls" || def.WebhookEnabled {
		t.Errorf("seeded defaults = %+v", def)
	}

	want := &models.NotificationSettings{
		WebhookEnabled: true, WebhookURL: "https://hook.example.com", NotifyExpiry: true, ExpiryDays: 14,
		NotifyFailures: false, NotifyAuthBurst: true, SMTPEnabled: true, SMTPHost: "smtp.example.com",
		SMTPPort: 465, SMTPSecurity: "tls", SMTPUsername: "u", SMTPPassword: "p", SMTPFrom: "noreply@example.com",
	}
	if err := SaveNotificationSettings(ctx, d, want); err != nil {
		t.Fatalf("SaveNotificationSettings: %v", err)
	}
	got, _ := GetNotificationSettings(ctx, d)
	if got.WebhookURL != want.WebhookURL || got.ExpiryDays != 14 || got.NotifyFailures || got.SMTPPort != 465 ||
		got.SMTPSecurity != "tls" || got.SMTPPassword != "p" || got.SMTPFrom != want.SMTPFrom {
		t.Errorf("round trip = %+v", got)
	}

	// Zero or empty stored values are read back as the documented defaults.
	zero := &models.NotificationSettings{}
	if err := SaveNotificationSettings(ctx, d, zero); err != nil {
		t.Fatal(err)
	}
	got, _ = GetNotificationSettings(ctx, d)
	if got.ExpiryDays != 30 || got.SMTPPort != 587 || got.SMTPSecurity != "starttls" {
		t.Errorf("zero values not normalised: %+v", got)
	}

	if _, err := d.ExecContext(ctx, `DELETE FROM notification_settings`); err != nil {
		t.Fatal(err)
	}
	got, err = GetNotificationSettings(ctx, d)
	if err != nil || got.ID != 1 || !got.NotifyExpiry || got.ExpiryDays != 30 {
		t.Errorf("settings with no row = %+v, %v, want built-in defaults", got, err)
	}
}

func TestNotificationLog_DedupesByEventKey(t *testing.T) {
	d := openFullDB(t)
	ctx := context.Background()

	if NotificationEventExists(ctx, d, "") {
		t.Error("empty event key must never count as existing")
	}
	entry := &models.NotificationLog{EventKey: "expiry:a", EventType: "expiry", Severity: "warn", Title: "t", Message: "m", Success: true}
	if err := AddNotificationLog(ctx, d, entry); err != nil {
		t.Fatalf("AddNotificationLog: %v", err)
	}
	if err := AddNotificationLog(ctx, d, entry); err != nil {
		t.Fatalf("duplicate AddNotificationLog: %v", err)
	}
	if !NotificationEventExists(ctx, d, "expiry:a") || NotificationEventExists(ctx, d, "expiry:b") {
		t.Error("NotificationEventExists wrong for present/absent key")
	}

	// Empty keys are stored as NULL, so they never collide with each other.
	for i := 0; i < 2; i++ {
		if err := AddNotificationLog(ctx, d, &models.NotificationLog{EventType: "failure", Severity: "err", Title: "x", Error: "boom"}); err != nil {
			t.Fatal(err)
		}
	}
	logs, err := GetNotificationLogs(ctx, d, 10)
	if err != nil || len(logs) != 3 {
		t.Fatalf("GetNotificationLogs = %d, %v, want 3", len(logs), err)
	}
	if got, _ := GetNotificationLogs(ctx, d, 2); len(got) != 2 {
		t.Errorf("limit 2 returned %d rows", len(got))
	}
}
