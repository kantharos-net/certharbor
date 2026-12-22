//nolint:bodyclose // every response is closed via t.Cleanup inside doRequest
package api_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"certharbor/internal/testutil/storefake"
	"certharbor/models"
	"certharbor/security"

	"github.com/pquerna/otp/totp"
)

func TestProfile_GetPatchPreferencesAndErrors(t *testing.T) {
	s := newStoreServer(t)
	useRealMissingUserSemantics(s)
	c := s.clientFor(t, "viewer")

	resp := s.send(t, c, http.MethodGet, "/api/v1/profile")
	wantStatus(t, resp, http.StatusOK)
	if b := decodeJSON(t, resp); b["username"] != "test-viewer" || b["role"] != "viewer" {
		t.Fatalf("profile = %v", b)
	}

	resp = s.sendJSON(t, c, http.MethodPatch, "/api/v1/profile", `{"displayName":"  Vi Ewer ","email":"Vi <vi@example.com>"}`)
	wantStatus(t, resp, http.StatusOK)
	if b := decodeJSON(t, resp); b["displayName"] != "Vi Ewer" || b["email"] != "vi@example.com" {
		t.Fatalf("patched = %v, want trimmed name and normalised address", b)
	}
	if u := s.Users["viewer"]; u.DisplayName != "Vi Ewer" || u.Email != "vi@example.com" {
		t.Fatalf("stored = %q %q", u.DisplayName, u.Email)
	}
	wantStatus(t, s.sendJSON(t, c, http.MethodPatch, "/api/v1/profile", `{"email":"not-an-address"}`), http.StatusUnprocessableEntity)
	wantStatus(t, s.sendJSON(t, c, http.MethodPatch, "/api/v1/profile", `{"email":""}`), http.StatusOK)

	resp = s.sendJSON(t, c, http.MethodPatch, "/api/v1/profile/preferences", `{"theme":"blue"}`)
	wantStatus(t, resp, http.StatusOK)
	if b := decodeJSON(t, resp); b["theme"] != "blue" {
		t.Fatalf("preferences = %v", b)
	}
	wantStatus(t, s.sendJSON(t, c, http.MethodPatch, "/api/v1/profile/preferences", `{}`), http.StatusOK)

	s.Store.FailOn("UpdateUserTheme", errors.New("boom"))
	wantStatus(t, s.sendJSON(t, c, http.MethodPatch, "/api/v1/profile/preferences", `{"theme":"dark"}`), http.StatusInternalServerError)
	s.Store.FailOn("UpdateUserInfo", errors.New("boom"))
	wantStatus(t, s.sendJSON(t, c, http.MethodPatch, "/api/v1/profile", `{"displayName":"x"}`), http.StatusInternalServerError)
}

// fakeAuth adapts FakeStore to the narrow AuthStore the TOTP replay check uses.
type fakeAuth struct{ *storefake.FakeStore }

func (f fakeAuth) UserByUsername(n string) (*models.User, error) { return f.GetUserByUsername(n) }
func (f fakeAuth) UserByID(id int) (*models.User, error)         { return f.GetUserByID(id) }
func (f fakeAuth) SetPasswordHash(id int, h string) error        { return f.UpdateUserPassword(id, h) }
func (f fakeAuth) UnusedRecoveryCodes(id int) (map[int]string, error) {
	return f.GetUnusedRecoveryCodes(id)
}

func (f fakeAuth) TOTPLastStep(ctx context.Context, id int) (int64, error) {
	return f.GetTOTPLastStep(ctx, id)
}

func TestProfile_ChangePassword(t *testing.T) {
	s := newStoreServer(t)
	useRealMissingUserSemantics(s)
	u := s.Users["viewer"]
	u.PasswordHash = security.HashPassword(strongPassword)
	c := s.clientFor(t, "viewer")
	const next = "N3w!Passw0rd-xyz"

	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/profile/password", `{"currentPassword":"wrong","newPassword":"`+next+`"}`), http.StatusUnauthorized)
	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/profile/password", `{"currentPassword":"`+strongPassword+`","newPassword":"weak"}`), http.StatusUnprocessableEntity)
	if !security.VerifyPassword(strongPassword, u.PasswordHash) {
		t.Fatal("rejected change must leave the password alone")
	}

	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/profile/password", `{"currentPassword":"`+strongPassword+`","newPassword":"`+next+`"}`), http.StatusNoContent)
	if !security.VerifyPassword(next, u.PasswordHash) {
		t.Fatal("password not changed")
	}

	s.Store.FailOn("UpdateUserPassword", errors.New("boom"))
	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/profile/password", `{"currentPassword":"`+next+`","newPassword":"`+strongPassword+`"}`), http.StatusInternalServerError)
}

func TestProfileMFA_EnrollConfirmDisable(t *testing.T) {
	s := newStoreServer(t)
	useRealMissingUserSemantics(s)
	u := s.Users["viewer"]
	u.PasswordHash = security.HashPassword(strongPassword)
	s.H.SetAuthStore(fakeAuth{s.Store})
	c := s.clientFor(t, "viewer")

	resp := s.send(t, c, http.MethodGet, "/api/v1/profile/mfa")
	wantStatus(t, resp, http.StatusOK)
	if b := decodeJSON(t, resp); b["enabled"] != false || b["pendingEnrollment"] != false {
		t.Fatalf("initial mfa = %v", b)
	}
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/profile/mfa/enrollment/qr"), http.StatusNotFound)
	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/profile/mfa/enrollment/confirm", `{"code":"123456"}`), http.StatusUnprocessableEntity)
	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/profile/mfa/disable", `{"currentPassword":"x","code":"123456"}`), http.StatusUnprocessableEntity)

	resp = s.send(t, c, http.MethodPost, "/api/v1/profile/mfa/enrollment")
	wantStatus(t, resp, http.StatusCreated)
	secret, _ := decodeJSON(t, resp)["manualEntryKey"].(string)
	if secret == "" || u.TOTPPendingSecret != secret {
		t.Fatalf("manualEntryKey %q, stored pending %q", secret, u.TOTPPendingSecret)
	}
	if b := decodeJSON(t, s.send(t, c, http.MethodGet, "/api/v1/profile/mfa")); b["pendingEnrollment"] != true {
		t.Fatalf("mfa after start = %v", b)
	}

	resp = s.send(t, c, http.MethodGet, "/api/v1/profile/mfa/enrollment/qr")
	wantStatus(t, resp, http.StatusOK)
	if ct := resp.Header.Get("Content-Type"); ct != "image/png" {
		t.Fatalf("qr content type = %q", ct)
	}
	if body := readBody(t, resp); len(body) < 8 || string(body[1:4]) != "PNG" {
		t.Fatal("qr body is not a PNG")
	}

	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/profile/mfa/enrollment/confirm", `{"code":"000000"}`), http.StatusUnprocessableEntity)
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	resp = s.sendJSON(t, c, http.MethodPost, "/api/v1/profile/mfa/enrollment/confirm", `{"code":"`+code+`"}`)
	wantStatus(t, resp, http.StatusOK)
	if codes, _ := decodeJSON(t, resp)["recoveryCodes"].([]any); len(codes) != 8 {
		t.Fatalf("recovery codes = %v, want 8", codes)
	}
	if !u.TOTPEnabled || len(s.Store.RecoveryCodes[u.ID]) != 8 {
		t.Fatalf("enabled=%v stored codes=%d", u.TOTPEnabled, len(s.Store.RecoveryCodes[u.ID]))
	}
	wantStatus(t, s.send(t, c, http.MethodPost, "/api/v1/profile/mfa/enrollment"), http.StatusUnprocessableEntity)
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/profile/mfa/enrollment/qr"), http.StatusNotFound)

	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/profile/mfa/disable", `{"currentPassword":"wrong","code":"`+code+`"}`), http.StatusUnauthorized)
	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/profile/mfa/disable", `{"currentPassword":"`+strongPassword+`","code":"000000"}`), http.StatusUnprocessableEntity)
	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/profile/mfa/disable", `{"currentPassword":"`+strongPassword+`","code":"`+code+`"}`), http.StatusNoContent)
	if u.TOTPEnabled {
		t.Fatal("2FA still enabled after disable")
	}

	s.Store.FailOn("UpdateUserTOTPPending", errors.New("boom"))
	wantStatus(t, s.send(t, c, http.MethodPost, "/api/v1/profile/mfa/enrollment"), http.StatusInternalServerError)
	s.Store.FailOn("UpdateUserTOTPPending", nil)
	s.send(t, c, http.MethodPost, "/api/v1/profile/mfa/enrollment")
	s.Store.FailOn("EnableUserTOTP", errors.New("boom"))
	code, _ = totp.GenerateCode(u.TOTPPendingSecret, time.Now())
	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/profile/mfa/enrollment/confirm", `{"code":"`+code+`"}`), http.StatusInternalServerError)
}

func TestSecurity_EventsAuditAndIPUnblock(t *testing.T) {
	s := newStoreServer(t)
	now := time.Now()
	s.Store.AuthLogRows = []*models.AuthLog{
		{ID: 1, Username: "alice", IP: "1.2.3.4", Success: true, Reason: "login", CreatedAt: now},
		{ID: 2, Username: "bob", IP: "5.6.7.8", Success: false, Reason: "bad password", CreatedAt: now},
	}
	c := s.clientFor(t, "admin")

	resp := s.send(t, c, http.MethodGet, "/api/v1/security/events?outcome=failure")
	wantStatus(t, resp, http.StatusOK)
	items, _ := decodeJSON(t, resp)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["outcome"] != "failure" || items[0].(map[string]any)["username"] != "bob" {
		t.Fatalf("failure filter = %v", items)
	}
	resp = s.send(t, c, http.MethodGet, "/api/v1/security/events?outcome=success&q=alice")
	items, _ = decodeJSON(t, resp)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["outcome"] != "success" {
		t.Fatalf("success filter = %v", items)
	}
	resp = s.send(t, c, http.MethodGet, "/api/v1/audit-events")
	wantStatus(t, resp, http.StatusOK)
	if items, _ = decodeJSON(t, resp)["items"].([]any); len(items) != 2 {
		t.Fatalf("audit items = %v, want 2", items)
	}

	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/security/events?page=200&pageSize=200"), http.StatusUnprocessableEntity)
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/audit-events?page=200&pageSize=200"), http.StatusUnprocessableEntity)
	s.Store.FailOn("GetAuthLogs", errors.New("boom"))
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/security/events"), http.StatusInternalServerError)
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/audit-events"), http.StatusInternalServerError)

	wantStatus(t, s.send(t, c, http.MethodDelete, "/api/v1/security/ip-blocks/9.9.9.9"), http.StatusNoContent)
	if !contains(s.Store.Calls(), "LogAuth") {
		t.Fatal("unblock must be audited through LogAuth")
	}
	wantStatus(t, s.send(t, c, http.MethodDelete, "/api/v1/security/ip-blocks/2001:0db8::1"), http.StatusUnprocessableEntity)
	wantStatus(t, s.send(t, c, http.MethodDelete, "/api/v1/security/ip-blocks/999.1.1.1"), http.StatusUnprocessableEntity)
}

func TestHistory_ListFiltersPaginatesAndErrors(t *testing.T) {
	s := newStoreServer(t)
	now := time.Now()
	s.Store.History = []*models.CertHistory{
		{ID: 1, Action: "issue", CertName: "a", Username: "u", Role: "admin", CreatedAt: now},
		{ID: 2, Action: "renew", CertName: "a", Details: "d", CreatedAt: now},
		{ID: 3, Action: "issue", CertName: "b", CreatedAt: now},
	}
	c := s.clientFor(t, "viewer")

	resp := s.send(t, c, http.MethodGet, "/api/v1/history?cert=a")
	wantStatus(t, resp, http.StatusOK)
	body := decodeJSON(t, resp)
	if items, _ := body["items"].([]any); len(items) != 2 {
		t.Fatalf("cert=a items = %v", items)
	}
	resp = s.send(t, c, http.MethodGet, "/api/v1/history?pageSize=1&page=2")
	wantStatus(t, resp, http.StatusOK)
	if items, _ := decodeJSON(t, resp)["items"].([]any); len(items) != 1 {
		t.Fatalf("page 2 items = %v", items)
	}
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/history?page=200&pageSize=200"), http.StatusUnprocessableEntity)
	s.Store.FailOn("GetHistory", errors.New("boom"))
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/history"), http.StatusInternalServerError)
}

func TestDashboard_CountsByExpiryStatusAndErrors(t *testing.T) {
	s := newStoreServer(t)
	root := filepath.Join(s.Dir, "root.crt")
	certPEM, _ := pemPair(t, "Root CA", 1)
	if err := os.WriteFile(root, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	s.Cfg.RootCert = root
	soon, later, past := time.Now().Add(5*24*time.Hour), time.Now().Add(400*24*time.Hour), time.Now().Add(-time.Hour)
	s.Store.Certs = map[int]*models.Certificate{
		1: {ID: 1, Name: "ok", ExpiresAt: &later},
		2: {ID: 2, Name: "soon", ExpiresAt: &soon},
		3: {ID: 3, Name: "gone", ExpiresAt: &past},
	}
	c := s.clientFor(t, "viewer")

	resp := s.send(t, c, http.MethodGet, "/api/v1/dashboard")
	wantStatus(t, resp, http.StatusOK)
	body := decodeJSON(t, resp)
	certs := body["certificates"].(map[string]any)
	by := certs["byStatus"].(map[string]any)
	if certs["total"] != float64(3) || certs["expiringSoon"] != float64(1) || by["ok"] != float64(1) || by["warning"] != float64(1) || by["expired"] != float64(1) {
		t.Fatalf("certificates = %v", certs)
	}
	ca := body["ca"].(map[string]any)
	if ca["reachable"] != true || !strings.Contains(ca["subject"].(string), "Root CA") || ca["fingerprintSha256"] == "" {
		t.Fatalf("ca = %v", ca)
	}

	s.CA.HealthErr = errors.New("down")
	resp = s.send(t, c, http.MethodGet, "/api/v1/dashboard")
	if decodeJSON(t, resp)["ca"].(map[string]any)["reachable"] != false {
		t.Fatal("CA health failure must report reachable=false")
	}

	s.Cfg.RootCert = filepath.Join(s.Dir, "absent.crt")
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/dashboard"), http.StatusInternalServerError)
	s.Store.FailOn("GetCerts", errors.New("boom"))
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/dashboard"), http.StatusInternalServerError)
}

func TestNotifications_GetPatchKeepsSecretAndTest(t *testing.T) {
	s := newStoreServer(t)
	s.Store.Notification = &models.NotificationSettings{SMTPHost: "smtp.example.com", SMTPPort: 587, SMTPPassword: "s3cret-smtp", ExpiryDays: 30}
	c := s.clientFor(t, "admin")

	resp := s.send(t, c, http.MethodGet, "/api/v1/admin/notifications")
	wantStatus(t, resp, http.StatusOK)
	got := decodeJSON(t, resp)
	if got["smtpHost"] != "smtp.example.com" {
		t.Fatalf("get = %v", got)
	}
	for k := range got {
		if strings.Contains(strings.ToLower(k), "password") {
			t.Fatalf("response exposes %q", k)
		}
	}

	resp = s.sendJSON(t, c, http.MethodPatch, "/api/v1/admin/notifications", `{"notifyExpiry":true,"expiryDays":14}`)
	wantStatus(t, resp, http.StatusOK)
	if b := decodeJSON(t, resp); b["expiryDays"] != float64(14) || b["notifyExpiry"] != true || b["smtpHost"] != "smtp.example.com" {
		t.Fatalf("patched = %v", b)
	}
	if s.Store.Notification.SMTPPassword != "s3cret-smtp" {
		t.Fatalf("omitting smtpPassword changed it to %q", s.Store.Notification.SMTPPassword)
	}
	wantStatus(t, s.sendJSON(t, c, http.MethodPatch, "/api/v1/admin/notifications", `{"smtpPassword":"rotated"}`), http.StatusOK)
	if s.Store.Notification.SMTPPassword != "rotated" {
		t.Fatalf("explicit smtpPassword not stored: %q", s.Store.Notification.SMTPPassword)
	}

	wantStatus(t, s.send(t, c, http.MethodPost, "/api/v1/admin/notifications/test"), http.StatusUnprocessableEntity)

	hits := make(chan string, 4)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits <- r.Header.Get("Content-Type")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(hook.Close)
	s.Store.Notification.WebhookEnabled, s.Store.Notification.WebhookURL = true, hook.URL
	wantStatus(t, s.send(t, c, http.MethodPost, "/api/v1/admin/notifications/test"), http.StatusNoContent)
	select {
	case ct := <-hits:
		if ct != "application/json" {
			t.Fatalf("webhook content type = %q", ct)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("webhook never received the test notification")
	}

	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	t.Cleanup(failing.Close)
	s.Store.Notification.WebhookURL = failing.URL
	wantStatus(t, s.send(t, c, http.MethodPost, "/api/v1/admin/notifications/test"), http.StatusInternalServerError)

	s.Store.FailOn("SaveNotificationSettings", errors.New("boom"))
	wantStatus(t, s.sendJSON(t, c, http.MethodPatch, "/api/v1/admin/notifications", `{"notifyFailures":true}`), http.StatusInternalServerError)
	s.Store.FailOn("GetNotificationSettings", errors.New("boom"))
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/admin/notifications"), http.StatusInternalServerError)
	wantStatus(t, s.send(t, c, http.MethodPost, "/api/v1/admin/notifications/test"), http.StatusInternalServerError)
}
