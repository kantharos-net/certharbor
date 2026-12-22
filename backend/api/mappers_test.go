package api

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"certharbor/handlers"

	"github.com/danielgtaylor/huma/v2"
)

func statusOf(t *testing.T, err error) int {
	t.Helper()
	var se huma.StatusError
	if !errors.As(err, &se) {
		t.Fatalf("error %v (%T) carries no HTTP status", err, err)
	}
	return se.GetStatus()
}

// TestErrorMappers pins what every map*Error does with the three error
// shapes handlers return: a validation failure is the caller's fault (422),
// a missing own-user row is 404 where the operation has one, and anything
// else passes through untouched for huma to answer 500.
func TestErrorMappers(t *testing.T) {
	validation := handlers.NewValidationError("bad input")
	wrappedValidation := fmt.Errorf("outer: %w", validation)
	boom := errors.New("database is down")

	mappers := map[string]func(error) error{
		"mapCertError":          mapCertError,
		"mapAcmeSettingsError":  mapAcmeSettingsError,
		"mapNotificationsError": mapNotificationsError,
		"mapProfileError":       mapProfileError,
		"validationOrInternal":  validationOrInternal,
	}
	for name, fn := range mappers {
		t.Run(name, func(t *testing.T) {
			if got := statusOf(t, fn(validation)); got != http.StatusUnprocessableEntity {
				t.Errorf("validation error: status = %d, want 422", got)
			}
			if got := statusOf(t, fn(wrappedValidation)); got != http.StatusUnprocessableEntity {
				t.Errorf("wrapped validation error: status = %d, want 422", got)
			}
			if got := fn(boom); !errors.Is(got, boom) {
				t.Errorf("unknown error = %v, want it returned unchanged", got)
			}
		})
	}

	t.Run("mapProfileError user not found", func(t *testing.T) {
		if got := statusOf(t, mapProfileError(handlers.ErrUserNotFound)); got != http.StatusNotFound {
			t.Errorf("status = %d, want 404", got)
		}
	})
}

func TestNewBinaryFileOutput(t *testing.T) {
	out := newBinaryFileOutput("server.pem", []byte("PEM"))
	if out.ContentType != "application/x-pem-file" {
		t.Errorf("ContentType = %q", out.ContentType)
	}
	if out.ContentDisposition != "attachment; filename=server.pem" {
		t.Errorf("ContentDisposition = %q", out.ContentDisposition)
	}
	if string(out.Body) != "PEM" {
		t.Errorf("Body = %q", out.Body)
	}
}

func TestNewCertificateSummaryBody(t *testing.T) {
	issued := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	expires := issued.Add(24 * time.Hour)
	b := newCertificateSummaryBody(&handlers.CertificateSummary{
		ID: 3, Name: "web", Domain: "web.test", Status: "active", KeyType: "EC", Serial: "0A",
		IssuedAt: &issued, ExpiresAt: &expires,
	})
	if b.ID != 3 || b.Name != "web" || b.Domain != "web.test" || b.Status != "active" || b.Serial != "0A" {
		t.Errorf("identity fields lost: %+v", b)
	}
	if b.IssuedAt == nil || !b.IssuedAt.Equal(issued) || b.ExpiresAt == nil || !b.ExpiresAt.Equal(expires) {
		t.Errorf("timestamps lost: %+v", b)
	}
}

func TestNewACMECertificateBody(t *testing.T) {
	expires := time.Now().Add(-time.Hour)
	b := newACMECertificateBody(&handlers.ACMECertificateSummary{
		ID: 9, Domain: "a.test", Email: "ops@a.test", Provider: "cloudflare", Status: "error",
		LastError: "dns timeout", AutoRenew: true, ExpiresAt: &expires,
	})
	if b.ID != 9 || b.Domain != "a.test" || b.Provider != "cloudflare" || b.LastError != "dns timeout" || !b.AutoRenew {
		t.Errorf("fields lost: %+v", b)
	}
	if b.ExpiryStatus != handlers.CertExpiryStatus(&expires) || b.ExpiryStatus != "expired" {
		t.Errorf("ExpiryStatus = %q, want expired for a past expiry", b.ExpiryStatus)
	}
}

func TestNewAcmeEventBody(t *testing.T) {
	b := newAcmeEventBody(&handlers.ACMEEvent{ID: 4, Domain: "a.test", Action: "renew", Message: "ok", CreatedAt: "2026-01-01"})
	if b.ID != 4 || b.Domain != "a.test" || b.Action != "renew" || b.Message != "ok" || b.CreatedAt != "2026-01-01" {
		t.Errorf("fields lost: %+v", b)
	}
}

func TestNewAcmeSettingsBody(t *testing.T) {
	b := newAcmeSettingsBody(&handlers.ACMESettingsRow{Email: "e@x", Provider: "route53", CFZoneID: "zone", R53KeyID: "AKIA", R53Region: "eu-west-1"})
	if b.Email != "e@x" || b.Provider != "route53" || b.CFZoneID != "zone" || b.R53KeyID != "AKIA" || b.R53Region != "eu-west-1" {
		t.Errorf("fields lost: %+v", b)
	}
}

func TestNewBackupBody(t *testing.T) {
	created := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	b := newBackupBody(handlers.BackupRecord{ID: "b1", SizeBytes: 42, CreatedAt: created})
	if b.ID != "b1" || b.SizeBytes != 42 || !b.CreatedAt.Equal(created) {
		t.Errorf("fields lost: %+v", b)
	}
	if want := BasePath + "/admin/backups/b1/download"; b.DownloadURL != want {
		t.Errorf("DownloadURL = %q, want %q", b.DownloadURL, want)
	}
}

func TestNewHistoryEntryBody(t *testing.T) {
	at := time.Now()
	b := newHistoryEntryBody(&handlers.HistoryEntry{ID: 1, Action: "issue", CertName: "web", Domain: "web.test", Details: "d", Username: "u", Role: "admin", CreatedAt: at})
	if b.ID != 1 || b.Action != "issue" || b.CertName != "web" || b.Username != "u" || b.Role != "admin" || !b.CreatedAt.Equal(at) {
		t.Errorf("fields lost: %+v", b)
	}
}

func TestNewNotificationsBody(t *testing.T) {
	b := newNotificationsBody(&handlers.NotificationSettingsRow{
		WebhookEnabled: true, WebhookURL: "https://h.test/x", NotifyExpiry: true, ExpiryDays: 14,
		NotifyFailures: true, NotifyAuthBurst: true, SMTPEnabled: true, SMTPHost: "smtp.test",
		SMTPPort: 587, SMTPSecurity: "starttls", SMTPUsername: "mailer", SMTPFrom: "ca@test",
	})
	if !b.WebhookEnabled || b.WebhookURL != "https://h.test/x" || !b.NotifyExpiry || b.ExpiryDays != 14 ||
		!b.NotifyFailures || !b.NotifyAuthBurst || !b.SMTPEnabled || b.SMTPHost != "smtp.test" ||
		b.SMTPPort != 587 || b.SMTPSecurity != "starttls" || b.SMTPUsername != "mailer" || b.SMTPFrom != "ca@test" {
		t.Errorf("fields lost: %+v", b)
	}
}

func TestNewProfileBody(t *testing.T) {
	b := newProfileBody(&handlers.ProfileRow{ID: 2, Username: "u", DisplayName: "U", Email: "u@x", Role: "viewer", Theme: "dark"})
	if b.ID != 2 || b.Username != "u" || b.DisplayName != "U" || b.Email != "u@x" || b.Role != "viewer" || b.Theme != "dark" {
		t.Errorf("fields lost: %+v", b)
	}
}

func TestNewSecurityEventBody(t *testing.T) {
	for _, tc := range []struct {
		success bool
		want    string
	}{{true, "success"}, {false, "failure"}} {
		b := newSecurityEventBody(&handlers.SecurityEvent{ID: 1, Username: "u", IP: "10.0.0.1", Success: tc.success, Reason: "r", CreatedAt: time.Now()})
		if b.Outcome != tc.want {
			t.Errorf("Success=%v: Outcome = %q, want %q", tc.success, b.Outcome, tc.want)
		}
		if b.Username != "u" || b.IP != "10.0.0.1" || b.Reason != "r" {
			t.Errorf("fields lost: %+v", b)
		}
	}
}

func TestNewTempUserBody(t *testing.T) {
	exp := time.Now().Add(time.Hour)
	b := newTempUserBody(&handlers.TempUserSummary{ID: 5, Username: "t", Role: "viewer", Note: "n", CreatedAt: time.Now(), ExpiresAt: &exp, Status: "active"})
	if b.ID != 5 || b.Username != "t" || b.Role != "viewer" || b.Note != "n" || b.Status != "active" || b.ExpiresAt == nil {
		t.Errorf("fields lost: %+v", b)
	}
}

func TestNewUserBodies(t *testing.T) {
	ip := "10.1.1.1"
	login := time.Now()
	sum := handlers.UserSummary{ID: 7, Username: "u", Role: "admin", IsActive: true, LastLogin: &login, LastIP: &ip, FailCount: 2}

	b := newUserBody(&sum)
	if b.ID != 7 || b.Role != "admin" || !b.IsActive || b.FailCount != 2 || b.LastIP != ip {
		t.Errorf("fields lost: %+v", b)
	}

	sum.LastIP = nil
	if got := newUserBody(&sum).LastIP; got != "" {
		t.Errorf("nil LastIP rendered as %q, want empty", got)
	}

	sum.LastIP = &ip
	d := newUserDetailBody(&handlers.UserDetail{UserSummary: sum, DisplayName: "U", Email: "u@x", Theme: "dark", TOTPEnabled: true, IPBlocked: true})
	if d.ID != 7 || d.LastIP != ip || d.DisplayName != "U" || d.Email != "u@x" || d.Theme != "dark" || !d.TOTPEnabled || !d.IPBlocked {
		t.Errorf("fields lost: %+v", d)
	}
}
