package api_test

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	humaapi "certharbor/api"
	"certharbor/models"
)

// collectKeys returns every object key in a decoded JSON value, with its path.
func collectKeys(node any, path string, out map[string]bool) {
	switch v := node.(type) {
	case map[string]any:
		for k, child := range v {
			out[path+"."+k] = true
			collectKeys(child, path+"."+k, out)
		}
	case []any:
		for _, child := range v {
			collectKeys(child, path, out)
		}
	}
}

// TestResponses_CarryNoSecretShapedKeys is the runtime twin of
// TestNoSecretShapedPropertiesInSpec: the spec test proves no secret-shaped
// property is declared readable, this proves the bodies actually written for
// the user, profile, MFA, notification and ACME settings operations carry
// none, even when the stored rows hold credentials.
func TestResponses_CarryNoSecretShapedKeys(t *testing.T) {
	srv := newStoreServer(t)
	login := time.Now()
	srv.Store.Users[200] = &models.User{ //nolint:gosec // G101: fixture values proving the scan, not credentials
		ID: 200, Username: "target", Role: "viewer", IsActive: true, CreatedAt: &login, LastLogin: &login,
		PasswordHash: "$2a$10$hashhashhashhashhashhashhashhash", TOTPEnabled: true, TOTPSecret: "JBSWY3DPEHPK3PXP",
		TOTPPendingSecret: "PENDINGSECRET", DisplayName: "Target", Email: "t@example.test",
	}
	srv.Store.Notification = &models.NotificationSettings{
		WebhookEnabled: true, WebhookURL: "https://hooks.example.test/x", SMTPEnabled: true, SMTPHost: "smtp.example.test",
		SMTPPort: 587, SMTPUsername: "mailer", SMTPPassword: "smtp-password-value",
	}
	srv.Store.ACMESettings = &models.ACMESettings{ //nolint:gosec // G101: fixture values proving the scan, not credentials
		Email: "ops@example.test", Provider: "route53", CFToken: "cf-token-value", R53KeyID: "AKIAEXAMPLE", R53SecretKey: "r53-secret-value",
	}
	admin := srv.clientFor(t, "admin")

	for _, path := range []string{
		"/api/v1/users", "/api/v1/users/200", "/api/v1/profile",
		"/api/v1/admin/notifications", "/api/v1/acme/settings", "/api/v1/session",
	} {
		t.Run(path, func(t *testing.T) {
			resp := srv.send(t, admin, http.MethodGet, path) //nolint:bodyclose // closed via t.Cleanup inside doRequest
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			var body any
			if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
				t.Fatalf("decode: %v", err)
			}
			keys := map[string]bool{}
			collectKeys(body, "", keys)
			if len(keys) == 0 {
				t.Fatal("response carried no keys, nothing was scanned")
			}
			for key := range keys {
				name := key[lastDot(key)+1:]
				if humaapi.Secretish.MatchString(name) {
					t.Errorf("response key %q is secret-shaped", key)
				}
			}
		})
	}
}

func lastDot(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '.' {
			return i
		}
	}
	return -1
}
