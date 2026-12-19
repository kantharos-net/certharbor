package handlers

import (
	"context"
	"database/sql"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"certharbor/config"
	"certharbor/internal/clock"
	"certharbor/models"
	"certharbor/security"

	_ "github.com/lib/pq"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

func lowCostHash(t *testing.T, pw string) string {
	t.Helper()
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const goodPassword = "Str0ng!Passw0rd"

func TestAPILogin_LocalLoginDisabled(t *testing.T) {
	h, _ := identityHandler(&config.Config{LocalLoginEnabled: false})
	rr := httptest.NewRecorder()
	res := h.APILogin(rr, reqFrom(uniqueIP(t)), "alice", goodPassword)
	if res.Outcome != LoginLocalDisabled {
		t.Fatalf("outcome = %v, want LoginLocalDisabled", res.Outcome)
	}
}

func TestAPILogin_SuccessEstablishesSessionAndCSRF(t *testing.T) {
	h, st := identityHandler(nil)
	u := addUser(st, 1, "alice", "admin", goodPassword)
	u.SessionEpoch = 7
	ip := uniqueIP(t)
	security.RL.Register(ip) // a prior failure must be forgotten on success

	rr := httptest.NewRecorder()
	res := h.APILogin(rr, reqFrom(ip), "alice", goodPassword)
	if res.Outcome != LoginAuthenticated || res.User == nil || res.User.ID != 1 || res.User.Role != "admin" {
		t.Fatalf("result = %+v", res)
	}
	if security.RL.Left(ip) != security.LimitCount {
		t.Fatalf("rate limiter not cleared after success")
	}
	s := sessionFrom(t, h, rr, h.SessionCookieName())
	if s.Values["user_id"] != 1 || s.Values["username"] != "alice" || s.Values["role"] != "admin" || s.Values["session_epoch"] != 7 {
		t.Fatalf("session values = %v", s.Values)
	}
	tok, _ := s.Values["csrf_token"].(string)
	if tok == "" {
		t.Fatal("no csrf token in session")
	}
	var csrfCookie string
	for _, c := range rr.Result().Cookies() {
		if c.Name == h.CSRFCookieName() {
			csrfCookie = c.Value
		}
	}
	if csrfCookie != tok {
		t.Fatalf("csrf cookie %q does not mirror session token %q", csrfCookie, tok)
	}
	e := st.AuthLogs()[0]
	if !e.Success || e.Username != "alice" || e.IP != ip {
		t.Fatalf("audit entry = %+v (IP must be host only)", e)
	}
}

func TestAPILogin_WrongPasswordCountsDownThenBlocks(t *testing.T) {
	h, st := identityHandler(nil)
	addUser(st, 1, "alice", "viewer", goodPassword)
	ip := uniqueIP(t)

	for i := 1; i < security.LimitCount; i++ {
		res := h.APILogin(httptest.NewRecorder(), reqFrom(ip), "alice", "nope")
		if res.Outcome != LoginInvalid || res.AttemptsLeft != security.LimitCount-i {
			t.Fatalf("attempt %d: %+v", i, res)
		}
	}
	res := h.APILogin(httptest.NewRecorder(), reqFrom(ip), "alice", "nope")
	if res.Outcome != LoginBlocked || res.RetryAfter <= 0 {
		t.Fatalf("final attempt: %+v", res)
	}
	wantAudit(t, st, "Wrong password (0 attempts remaining)")
	wantAudit(t, st, "Wrong password (4 attempts remaining)")
	for _, e := range st.AuthLogs() {
		if e.Success {
			t.Fatalf("failed login audited as success: %+v", e)
		}
	}
}

func TestAPILogin_UnknownUserIsIndistinguishableFromWrongPassword(t *testing.T) {
	h, st := identityHandler(nil)
	res := h.APILogin(httptest.NewRecorder(), reqFrom(uniqueIP(t)), "ghost", goodPassword)
	if res.Outcome != LoginInvalid || res.AttemptsLeft != security.LimitCount-1 {
		t.Fatalf("result = %+v", res)
	}
	wantAudit(t, st, "Wrong password (4 attempts remaining)")
}

func TestAPILogin_DisabledAccount(t *testing.T) {
	h, st := identityHandler(nil)
	addUser(st, 1, "alice", "viewer", goodPassword).IsActive = false
	res := h.APILogin(httptest.NewRecorder(), reqFrom(uniqueIP(t)), "alice", goodPassword)
	if res.Outcome != LoginDisabled || res.User != nil {
		t.Fatalf("result = %+v", res)
	}
	wantAudit(t, st, "Account is disabled")
}

func TestAPILogin_RehashesWeakBcryptHash(t *testing.T) {
	h, st := identityHandler(nil)
	u := addUser(st, 1, "alice", "viewer", goodPassword)
	// A bare-cost hash is below the default cost, so it must be upgraded.
	u.PasswordHash = lowCostHash(t, goodPassword)
	old := u.PasswordHash
	res := h.APILogin(httptest.NewRecorder(), reqFrom(uniqueIP(t)), "alice", goodPassword)
	if res.Outcome != LoginAuthenticated {
		t.Fatalf("result = %+v", res)
	}
	if st.Users[1].PasswordHash == old || security.NeedsPasswordRehash(st.Users[1].PasswordHash) {
		t.Fatal("hash was not upgraded to the current cost")
	}
	if !security.VerifyPassword(goodPassword, st.Users[1].PasswordHash) {
		t.Fatal("upgraded hash no longer verifies the password")
	}
}

func TestAPILogin_TOTPUserParksPendingStateThenVerifies(t *testing.T) {
	h, st := identityHandler(nil)
	clk := clock.NewFake(time.Now())
	h.SetClock(clk)
	u := addUser(st, 1, "alice", "manager", goodPassword)
	key, _ := totp.Generate(totp.GenerateOpts{Issuer: "t", AccountName: "alice"})
	u.TOTPEnabled, u.TOTPSecret = true, key.Secret()
	ip := uniqueIP(t)

	rr := httptest.NewRecorder()
	res := h.APILogin(rr, reqFrom(ip), "alice", goodPassword)
	if res.Outcome != LoginMFARequired || res.User != nil {
		t.Fatalf("login result = %+v", res)
	}
	s := sessionFrom(t, h, rr, h.SessionCookieName())
	if s.Values["user_id"] != nil {
		t.Fatal("session must not be authenticated before the second factor")
	}
	if s.Values["pending_2fa_user_id"] != 1 {
		t.Fatalf("pending user = %v", s.Values["pending_2fa_user_id"])
	}

	code, _ := totp.GenerateCode(key.Secret(), time.Now())
	mfaRR := httptest.NewRecorder()
	mfa := h.APIVerifyMFA(mfaRR, reqFrom(ip, rr.Result().Cookies()...), " "+code+" ", false)
	if mfa.Outcome != LoginAuthenticated || mfa.User == nil || mfa.User.Username != "alice" {
		t.Fatalf("mfa result = %+v", mfa)
	}
	after := sessionFrom(t, h, mfaRR, h.SessionCookieName())
	if after.Values["user_id"] != 1 || after.Values["pending_2fa_user_id"] != nil {
		t.Fatalf("session after MFA = %v", after.Values)
	}
	if st.TOTPSteps[1] != clk.Now().Unix()/30 {
		t.Fatalf("replay step not recorded: %v", st.TOTPSteps)
	}
}

func TestAPILogin_ClearsStalePendingState(t *testing.T) {
	h, st := identityHandler(nil)
	addUser(st, 1, "alice", "viewer", goodPassword)
	cookies := cookiesFor(t, h.store, h.SessionCookieName(), map[interface{}]interface{}{
		"pending_2fa_user_id": 99, "pending_2fa_expires": time.Now().Add(time.Minute).Unix(),
	})
	rr := httptest.NewRecorder()
	h.APILogin(rr, reqFrom(uniqueIP(t), cookies...), "alice", "wrong-password")
	s := sessionFrom(t, h, rr, h.SessionCookieName())
	if s.Values["pending_2fa_user_id"] != nil {
		t.Fatal("stale pending 2FA state survived a fresh credential submission")
	}
}

func TestAPIVerifyMFA_NoPendingLogin(t *testing.T) {
	h, _ := identityHandler(nil)
	res := h.APIVerifyMFA(httptest.NewRecorder(), reqFrom(uniqueIP(t)), "123456", false)
	if res.Outcome != LoginNoPending {
		t.Fatalf("outcome = %v", res.Outcome)
	}
}

func TestAPIVerifyMFA_PendingUserNoLongerEligibleClearsPending(t *testing.T) {
	h, st := identityHandler(nil)
	addUser(st, 1, "alice", "viewer", goodPassword) // TOTP not enabled
	cookies := cookiesFor(t, h.store, h.SessionCookieName(), map[interface{}]interface{}{
		"pending_2fa_user_id": 1, "pending_2fa_expires": time.Now().Add(time.Minute).Unix(),
	})
	rr := httptest.NewRecorder()
	res := h.APIVerifyMFA(rr, reqFrom(uniqueIP(t), cookies...), "123456", false)
	if res.Outcome != LoginNoPending {
		t.Fatalf("outcome = %v", res.Outcome)
	}
	s := sessionFrom(t, h, rr, h.SessionCookieName())
	if s.Values["pending_2fa_user_id"] != nil {
		t.Fatal("pending state not cleared")
	}
}

func TestAPIVerifyMFA_WrongCodeBlocksAfterAllowance(t *testing.T) {
	h, st := identityHandler(nil)
	u := addUser(st, 1, "alice", "viewer", goodPassword)
	key, _ := totp.Generate(totp.GenerateOpts{Issuer: "t", AccountName: "alice"})
	u.TOTPEnabled, u.TOTPSecret = true, key.Secret()
	cookies := cookiesFor(t, h.store, h.SessionCookieName(), map[interface{}]interface{}{
		"pending_2fa_user_id": 1, "pending_2fa_expires": time.Now().Add(time.Minute).Unix(),
	})
	ip := uniqueIP(t)
	res := h.APIVerifyMFA(httptest.NewRecorder(), reqFrom(ip, cookies...), "000000", false)
	if res.Outcome != LoginInvalid || res.AttemptsLeft != security.LimitCount-1 {
		t.Fatalf("first wrong code: %+v", res)
	}
	wantAudit(t, st, "Wrong 2FA code (4 attempts remaining)")
	for i := 0; i < security.LimitCount-2; i++ {
		h.APIVerifyMFA(httptest.NewRecorder(), reqFrom(ip, cookies...), "000000", false)
	}
	res = h.APIVerifyMFA(httptest.NewRecorder(), reqFrom(ip, cookies...), "000000", false)
	if res.Outcome != LoginBlocked || res.RetryAfter <= 0 {
		t.Fatalf("last wrong code: %+v", res)
	}
}

func TestAPIVerifyMFA_RecoveryCodeIsSingleUse(t *testing.T) {
	h, st := identityHandler(nil)
	u := addUser(st, 1, "alice", "viewer", goodPassword)
	u.TOTPEnabled, u.TOTPSecret = true, "JBSWY3DPEHPK3PXP"
	codes, hashes := generateRecoveryCodes(2)
	if err := st.ReplaceRecoveryCodes(1, hashes); err != nil {
		t.Fatal(err)
	}
	cookies := cookiesFor(t, h.store, h.SessionCookieName(), map[interface{}]interface{}{
		"pending_2fa_user_id": 1, "pending_2fa_expires": time.Now().Add(time.Minute).Unix(),
	})
	ip := uniqueIP(t)

	res := h.APIVerifyMFA(httptest.NewRecorder(), reqFrom(ip, cookies...), strings.ToLower(codes[0]), true)
	if res.Outcome != LoginAuthenticated {
		t.Fatalf("recovery login: %+v", res)
	}
	wantAudit(t, st, "Login with recovery code")
	if len(st.RecoveryCodes[1]) != 1 {
		t.Fatalf("used recovery code not consumed: %d left", len(st.RecoveryCodes[1]))
	}
	res = h.APIVerifyMFA(httptest.NewRecorder(), reqFrom(ip, cookies...), codes[0], true)
	if res.Outcome != LoginInvalid {
		t.Fatalf("reused recovery code: %+v", res)
	}
}

func TestPending2FAUserID_ExpiryStoredAsString(t *testing.T) {
	h, _ := identityHandler(nil)
	h.SetClock(clock.NewFake(time.Unix(1000, 0)))
	live := cookiesFor(t, h.store, h.SessionCookieName(), map[interface{}]interface{}{
		"pending_2fa_user_id": 4, "pending_2fa_expires": "2000",
	})
	if got := h.pending2FAUserID(reqFrom("203.0.113.1", live...)); got != 4 {
		t.Fatalf("live string expiry: got %d", got)
	}
	dead := cookiesFor(t, h.store, h.SessionCookieName(), map[interface{}]interface{}{
		"pending_2fa_user_id": 4, "pending_2fa_expires": "500",
	})
	if got := h.pending2FAUserID(reqFrom("203.0.113.1", dead...)); got != 0 {
		t.Fatalf("expired string expiry: got %d", got)
	}
}

func TestCompleteLogin_ReplacesPriorSessionValues(t *testing.T) {
	h, _ := identityHandler(nil)
	cookies := cookiesFor(t, h.store, h.SessionCookieName(), map[interface{}]interface{}{
		"csrf_token": "attacker-fixed", "extra": "stale",
	})
	rr := httptest.NewRecorder()
	h.completeLogin(rr, reqFrom(uniqueIP(t), cookies...), &models.User{ID: 3, Username: "bob", Role: "viewer"}, "")
	s := sessionFrom(t, h, rr, h.SessionCookieName())
	if s.Values["extra"] != nil || s.Values["csrf_token"] == "attacker-fixed" {
		t.Fatalf("pre-login session values survived (fixation): %v", s.Values)
	}
}

func TestAuthStore_DefaultsToDatabaseBackedStore(t *testing.T) {
	h := &Handler{cfg: &config.Config{}}
	if _, ok := h.authStore().(dbAuthStore); !ok {
		t.Fatalf("authStore() = %T, want dbAuthStore when none injected", h.authStore())
	}
}

// An unreachable database must surface as an error through every forwarded call.
func TestDBAuthStore_PropagatesDatabaseErrors(t *testing.T) {
	d, err := sql.Open("postgres", "postgres://u:p@127.0.0.1:1/x?sslmode=disable&connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s := dbAuthStore{db: d}
	ctx := context.Background()
	_, e1 := s.UserByUsername("a")
	_, e2 := s.UserByID(1)
	e3 := s.LogAuth("a", "ip", true, "r")
	e4 := s.SetPasswordHash(1, "h")
	_, e5 := s.UnusedRecoveryCodes(1)
	e6 := s.UseRecoveryCode(1)
	_, e7 := s.TOTPLastStep(ctx, 1)
	e8 := s.SetTOTPLastStep(ctx, 1, 1)
	for i, e := range []error{e1, e2, e3, e4, e5, e6, e7, e8} {
		if e == nil {
			t.Errorf("call %d swallowed the database error", i)
		}
	}
}

func TestGenerateTempCredentials(t *testing.T) {
	name := generateTempUsername()
	if !strings.HasPrefix(name, "guest-") || len(name) != len("guest-")+6 {
		t.Fatalf("username = %q", name)
	}
	if strings.ContainsAny(name[len("guest-"):], "01l") {
		t.Fatalf("ambiguous characters in %q", name)
	}
	pw := generateTempPassword(16)
	if len(pw) != 16 {
		t.Fatalf("password length = %d", len(pw))
	}
	if pw == generateTempPassword(16) {
		t.Fatal("two generated passwords collided")
	}
	if strings.ContainsAny(pw, "0O1lIi") {
		t.Fatalf("ambiguous characters in %q", pw)
	}
}
