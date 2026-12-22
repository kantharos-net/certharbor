//nolint:bodyclose // every response is closed via t.Cleanup inside doRequest
package api_test

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"certharbor/db"
	"certharbor/internal/testutil/storefake"
	"certharbor/models"
	"certharbor/security"
)

const strongPassword = "Str0ng!Passw0rd"

// missingUserStore gives GetUserByID the real db contract, (nil, nil) for an
// absent row; FakeStore returns sql.ErrNoRows, which would surface as a 500.
type missingUserStore struct{ *storefake.FakeStore }

func (m missingUserStore) GetUserByID(id int) (*models.User, error) {
	u, err := m.FakeStore.GetUserByID(id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return u, err
}

// UPDATE on an absent row affects zero rows without error in the real db.
func (m missingUserStore) UpdateUserActive(id int, active bool) error {
	if err := m.FakeStore.UpdateUserActive(id, active); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return nil
}

func useRealMissingUserSemantics(s *storeServer) { s.H.SetStore(missingUserStore{s.Store}) }

func userPath(u *models.User, suffix string) string {
	return "/api/v1/users/" + strconv.Itoa(u.ID) + suffix
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

func decodeJSONArray(t *testing.T, resp *http.Response) []map[string]any {
	t.Helper()
	var out []map[string]any
	if err := json.Unmarshal(readBody(t, resp), &out); err != nil {
		t.Fatalf("decode JSON array: %v", err)
	}
	return out
}

// primeCSRF mints the anonymous CSRF cookie pair the way the SPA's boot call
// does and returns the token to echo in X-CSRF-Token.
func primeCSRF(t *testing.T, s *storeServer, c *http.Client) string {
	t.Helper()
	resp := doRequest(t, c, http.MethodGet, s.URL+"/api/v1/session", nil, nil)
	token := cookieValue(resp.Cookies(), "certharbor-csrf")
	if token == "" {
		t.Fatal("GET /api/v1/session did not mint a CSRF cookie")
	}
	return token
}

func (s *storeServer) sendJSONToken(t *testing.T, client *http.Client, token, method, path, body string) *http.Response {
	t.Helper()
	return doRequest(t, client, method, s.URL+path, strings.NewReader(body), func(r *http.Request) {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", token)
	})
}

func seedResetToken(s *storeServer, userID int, raw string, expires time.Time) {
	sum := sha256.Sum256([]byte(raw))
	if err := s.Store.CreatePasswordResetToken(userID, hex.EncodeToString(sum[:]), "", expires); err != nil {
		panic(err)
	}
}

func TestUsers_ListFiltersPaginatesAndStoreError(t *testing.T) {
	s := newStoreServer(t)
	ip := "10.0.0.9"
	s.Users["viewer"].LastIP = &ip
	c := s.clientFor(t, "admin")

	resp := s.send(t, c, http.MethodGet, "/api/v1/users?q=MANAGER")
	wantStatus(t, resp, http.StatusOK)
	items, _ := decodeJSON(t, resp)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["username"] != "test-manager" {
		t.Fatalf("q=MANAGER items = %v, want only test-manager", items)
	}

	resp = s.send(t, c, http.MethodGet, "/api/v1/users?pageSize=2&page=2")
	wantStatus(t, resp, http.StatusOK)
	items, _ = decodeJSON(t, resp)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["username"] != "test-admin" {
		t.Fatalf("page 2 = %v, want the single admin row", items)
	}

	resp = s.send(t, c, http.MethodGet, "/api/v1/users?q=test-viewer")
	items, _ = decodeJSON(t, resp)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["lastIp"] != ip {
		t.Fatalf("lastIp = %v, want %s", items, ip)
	}

	s.Store.FailOn("GetAllUsers", errors.New("boom"))
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/users"), http.StatusInternalServerError)
}

func TestUsers_GetDetailAndNotFound(t *testing.T) {
	s := newStoreServer(t)
	useRealMissingUserSemantics(s)
	c := s.clientFor(t, "admin")
	s.Users["viewer"].DisplayName = "View Er"
	s.Users["viewer"].TOTPEnabled = true

	resp := s.send(t, c, http.MethodGet, userPath(s.Users["viewer"], ""))
	wantStatus(t, resp, http.StatusOK)
	body := decodeJSON(t, resp)
	if body["displayName"] != "View Er" || body["totpEnabled"] != true || body["ipBlocked"] != false {
		t.Fatalf("detail = %v", body)
	}
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/users/9999"), http.StatusNotFound)
}

func TestUsers_CreateReturns201AndPersists(t *testing.T) {
	s := newStoreServer(t)
	c := s.clientFor(t, "admin")

	resp := s.sendJSON(t, c, http.MethodPost, "/api/v1/users", `{"username":"newbie","password":"`+strongPassword+`","role":"viewer"}`)
	wantStatus(t, resp, http.StatusCreated)
	body := decodeJSON(t, resp)
	if body["username"] != "newbie" || body["role"] != "viewer" || body["isActive"] != true {
		t.Fatalf("created body = %v", body)
	}
	if _, leaked := body["password"]; leaked {
		t.Fatal("response must not echo the password")
	}
	u, err := s.Store.GetUserByUsername("newbie")
	if err != nil || !security.VerifyPassword(strongPassword, u.PasswordHash) {
		t.Fatalf("stored user = %v, %v; want a hash of the supplied password", u, err)
	}
}

func TestUsers_CreateValidationAndStoreFailure(t *testing.T) {
	s := newStoreServer(t)
	c := s.clientFor(t, "admin")

	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/users", `{"username":"x","password":"abc","role":"viewer"}`), http.StatusUnprocessableEntity)
	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/users", `{"username":"x","password":"`+strongPassword+`","role":"root"}`), http.StatusUnprocessableEntity)

	s.Store.FailOn("CreateUser", errors.New("duplicate"))
	resp := s.sendJSON(t, c, http.MethodPost, "/api/v1/users", `{"username":"dup","password":"`+strongPassword+`","role":"viewer"}`)
	wantStatus(t, resp, http.StatusUnprocessableEntity)
}

func TestUsers_UpdateRoleActiveSelfTargetAndErrors(t *testing.T) {
	s := newStoreServer(t)
	c := s.clientFor(t, "admin")
	path := userPath(s.Users["viewer"], "")

	resp := s.sendJSON(t, c, http.MethodPatch, path, `{"role":"manager","isActive":false}`)
	wantStatus(t, resp, http.StatusOK)
	if b := decodeJSON(t, resp); b["role"] != "manager" || b["isActive"] != false {
		t.Fatalf("update both = %v", b)
	}
	wantStatus(t, s.sendJSON(t, c, http.MethodPatch, path, `{"role":"admin"}`), http.StatusOK)
	wantStatus(t, s.sendJSON(t, c, http.MethodPatch, path, `{"isActive":true}`), http.StatusOK)
	if u := s.Users["viewer"]; u.Role != "admin" || !u.IsActive {
		t.Fatalf("stored = %+v, want admin and active", u)
	}

	wantStatus(t, s.sendJSON(t, c, http.MethodPatch, path, `{}`), http.StatusUnprocessableEntity)
	wantStatus(t, s.sendJSON(t, c, http.MethodPatch, userPath(s.Users["admin"], ""), `{"isActive":false}`), http.StatusForbidden)
	if !s.Users["admin"].IsActive {
		t.Fatal("self-target must not change the actor")
	}

	useRealMissingUserSemantics(s)
	wantStatus(t, s.sendJSON(t, c, http.MethodPatch, "/api/v1/users/9999", `{"isActive":true}`), http.StatusNotFound)

	s.Store.FailOn("UpdateUserRole", errors.New("boom"))
	wantStatus(t, s.sendJSON(t, c, http.MethodPatch, userPath(s.Users["manager"], ""), `{"role":"viewer"}`), http.StatusInternalServerError)
}

func TestUsers_DeleteRemovesAndRejectsSelfAndStoreError(t *testing.T) {
	s := newStoreServer(t)
	c := s.clientFor(t, "admin")
	id := s.Users["viewer"].ID

	wantStatus(t, s.send(t, c, http.MethodDelete, userPath(s.Users["viewer"], "")), http.StatusNoContent)
	if _, ok := s.Store.Users[id]; ok {
		t.Fatal("user still stored after delete")
	}
	wantStatus(t, s.send(t, c, http.MethodDelete, "/api/v1/users/9999"), http.StatusNoContent)
	wantStatus(t, s.send(t, c, http.MethodDelete, userPath(s.Users["admin"], "")), http.StatusForbidden)

	s.Store.FailOn("DeleteUser", errors.New("boom"))
	wantStatus(t, s.send(t, c, http.MethodDelete, userPath(s.Users["manager"], "")), http.StatusInternalServerError)
}

func TestUsers_ResetPasswordChangesHashAndMapsErrors(t *testing.T) {
	s := newStoreServer(t)
	useRealMissingUserSemantics(s)
	c := s.clientFor(t, "admin")
	target := s.Users["viewer"]
	path := userPath(target, "/password-reset")

	wantStatus(t, s.sendJSON(t, c, http.MethodPost, path, `{"newPassword":"weak"}`), http.StatusUnprocessableEntity)
	wantStatus(t, s.sendJSON(t, c, http.MethodPost, path, `{"newPassword":"`+strongPassword+`"}`), http.StatusOK)
	if !security.VerifyPassword(strongPassword, target.PasswordHash) {
		t.Fatal("stored hash does not match the new password")
	}
	if got := s.Store.Calls(); !contains(got, "BumpSessionEpoch") {
		t.Fatalf("calls = %v, want BumpSessionEpoch so old sessions die", got)
	}

	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/users/9999/password-reset", `{"newPassword":"`+strongPassword+`"}`), http.StatusNotFound)
	s.Store.FailOn("UpdateUserPassword", errors.New("boom"))
	wantStatus(t, s.sendJSON(t, c, http.MethodPost, path, `{"newPassword":"`+strongPassword+`"}`), http.StatusInternalServerError)
}

func TestTempUsers_ListCreateDeleteAndErrors(t *testing.T) {
	s := newStoreServer(t)
	c := s.clientFor(t, "admin")
	soon := time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339)

	resp := s.sendJSON(t, c, http.MethodPost, "/api/v1/temporary-users", `{"role":"viewer","note":"audit","expiresAt":"`+soon+`"}`)
	wantStatus(t, resp, http.StatusCreated)
	created := decodeJSON(t, resp)
	if p, _ := created["passphrase"].(string); p == "" || created["status"] != "active" || created["note"] != "audit" {
		t.Fatalf("created = %v", created)
	}

	resp = s.send(t, c, http.MethodGet, "/api/v1/temporary-users")
	wantStatus(t, resp, http.StatusOK)
	list := decodeJSONArray(t, resp)
	if len(list) != 1 || list[0]["note"] != "audit" {
		t.Fatalf("list = %v", list)
	}
	if _, leaked := list[0]["passphrase"]; leaked {
		t.Fatal("list must not expose passphrases")
	}

	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/temporary-users", `{"role":"viewer","expiresAt":"`+past+`"}`), http.StatusUnprocessableEntity)

	s.Store.TempUsers[99] = &db.TempUserRow{ID: 99, Username: "old", Role: "viewer"}
	wantStatus(t, s.send(t, c, http.MethodDelete, "/api/v1/temporary-users/99"), http.StatusNoContent)
	wantStatus(t, s.send(t, c, http.MethodDelete, "/api/v1/temporary-users/99"), http.StatusNotFound)

	s.Store.FailOn("DeleteTempUser", errors.New("boom"))
	wantStatus(t, s.send(t, c, http.MethodDelete, "/api/v1/temporary-users/1"), http.StatusInternalServerError)
	s.Store.FailOn("CreateTempUser", errors.New("boom"))
	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/temporary-users", `{"role":"viewer","expiresAt":"`+soon+`"}`), http.StatusUnprocessableEntity)
	s.Store.FailOn("ListTempUsers", errors.New("boom"))
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/temporary-users"), http.StatusInternalServerError)
}

func TestPasswordReset_FlowThroughPublicOperations(t *testing.T) {
	s := newStoreServer(t)
	useRealMissingUserSemantics(s)
	anon := newClient(t)
	tk := primeCSRF(t, s, anon)
	user := s.Users["viewer"]
	user.Email = "viewer@example.com"
	post := func(path, body string) *http.Response {
		return s.sendJSONToken(t, anon, tk, http.MethodPost, "/api/v1/password-reset/"+path, body)
	}

	// No SMTP configured: always 202 (no account enumeration), nothing stored.
	wantStatus(t, post("requests", `{"email":" ghost "}`), http.StatusAccepted)
	wantStatus(t, post("requests", `{"email":"viewer@example.com"}`), http.StatusAccepted)
	if len(s.Store.ResetTokens) != 0 {
		t.Fatalf("tokens = %d, want none without SMTP", len(s.Store.ResetTokens))
	}

	tok := "raw-reset-token"
	seedResetToken(s, user.ID, tok, time.Now().Add(time.Hour))

	wantStatus(t, post("validate", `{"token":"`+tok+`"}`), http.StatusNoContent)
	wantStatus(t, post("validate", `{"token":"nope"}`), http.StatusUnprocessableEntity)
	wantStatus(t, post("confirm", `{"token":"nope","newPassword":"`+strongPassword+`"}`), http.StatusUnprocessableEntity)
	wantStatus(t, post("confirm", `{"token":"`+tok+`","newPassword":"weak"}`), http.StatusUnprocessableEntity)

	wantStatus(t, post("confirm", `{"token":"`+tok+`","newPassword":"`+strongPassword+`"}`), http.StatusNoContent)
	if !security.VerifyPassword(strongPassword, user.PasswordHash) {
		t.Fatal("password not changed by confirm")
	}
	wantStatus(t, post("validate", `{"token":"`+tok+`"}`), http.StatusUnprocessableEntity)

	tok2 := "second-token"
	seedResetToken(s, user.ID, tok2, time.Now().Add(time.Hour))
	user.IsActive = false
	wantStatus(t, post("confirm", `{"token":"`+tok2+`","newPassword":"`+strongPassword+`"}`), http.StatusUnprocessableEntity)
	user.IsActive = true
	s.Store.FailOn("UpdateUserPassword", errors.New("boom"))
	wantStatus(t, post("confirm", `{"token":"`+tok2+`","newPassword":"`+strongPassword+`"}`), http.StatusInternalServerError)
}
