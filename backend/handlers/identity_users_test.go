package handlers

import (
	"errors"
	"strings"
	"testing"
	"time"

	"certharbor/config"
	appdb "certharbor/db"
	"certharbor/internal/clock"
	"certharbor/models"
	"certharbor/security"
)

func strp(s string) *string { return &s }
func boolp(b bool) *bool    { return &b }

// ---- profile ----

func TestProfile_GetUpdateRoundTrip(t *testing.T) {
	h, st := identityHandler(nil)
	st.Users[1] = &models.User{ID: 1, Username: "alice", Role: "manager", IsActive: true, Theme: "dark", DisplayName: "Al", PasswordHash: "secret-hash", TOTPSecret: "secret-totp"}

	row, err := h.GetProfile(1)
	if err != nil || row.Username != "alice" || row.DisplayName != "Al" || row.Role != "manager" {
		t.Fatalf("get: %+v %v", row, err)
	}
	row, err = h.UpdateProfile(1, &ProfilePatch{DisplayName: strp("  Alice A  "), Email: strp(" Alice <a@example.com> ")})
	if err != nil || row.DisplayName != "Alice A" || row.Email != "a@example.com" {
		t.Fatalf("update: %+v %v", row, err)
	}
	if st.Users[1].Email != "a@example.com" {
		t.Fatalf("not persisted: %+v", st.Users[1])
	}
	if _, err := h.UpdateProfile(1, &ProfilePatch{Email: strp("not-an-email")}); !isValidation(err) {
		t.Fatalf("invalid email: %v", err)
	}
	if st.Users[1].Email != "a@example.com" {
		t.Fatal("invalid patch must not write")
	}
}

func TestProfile_NotFoundAndStoreErrors(t *testing.T) {
	h, st := identityHandler(nil)
	st.Users[1] = &models.User{ID: 1, Username: "alice", PasswordHash: security.HashPassword(goodPassword)}

	// The fake reports a missing row as sql.ErrNoRows, which handlers pass through.
	if _, err := h.GetProfile(9); err == nil {
		t.Error("GetProfile of missing user must fail")
	}
	if _, err := h.UpdateProfile(9, &ProfilePatch{}); err == nil {
		t.Error("UpdateProfile of missing user must fail")
	}
	if _, err := h.ChangePassword(9, "a", goodPassword); err == nil {
		t.Error("ChangePassword of missing user must fail")
	}
	if _, err := h.UpdateProfilePreferences(9, &ProfilePreferencesPatch{}); err == nil {
		t.Error("preferences of missing user must fail")
	}

	st.FailOn("UpdateUserInfo", errBoom)
	if _, err := h.UpdateProfile(1, &ProfilePatch{DisplayName: strp("x")}); !errors.Is(err, errBoom) {
		t.Errorf("update failure: %v", err)
	}
	st.FailOn("UpdateUserInfo", nil)
	st.FailOn("UpdateUserTheme", errBoom)
	if _, err := h.UpdateProfilePreferences(1, &ProfilePreferencesPatch{Theme: strp("light")}); !errors.Is(err, errBoom) {
		t.Errorf("theme failure: %v", err)
	}
	st.FailOn("UpdateUserTheme", nil)
	st.FailOn("GetUserByID", errBoom)
	if _, err := h.GetProfile(1); !errors.Is(err, errBoom) {
		t.Errorf("get failure: %v", err)
	}
	if _, err := h.UpdateProfile(1, &ProfilePatch{}); !errors.Is(err, errBoom) {
		t.Errorf("update lookup failure: %v", err)
	}
	if _, err := h.UpdateProfilePreferences(1, &ProfilePreferencesPatch{}); !errors.Is(err, errBoom) {
		t.Errorf("prefs lookup failure: %v", err)
	}
	if _, err := h.ChangePassword(1, goodPassword, goodPassword); !errors.Is(err, errBoom) {
		t.Errorf("change lookup failure: %v", err)
	}
}

func TestProfilePreferences_ThemeRoundTrip(t *testing.T) {
	h, st := identityHandler(nil)
	st.Users[1] = &models.User{ID: 1, Username: "alice", Theme: "dark"}
	row, err := h.UpdateProfilePreferences(1, &ProfilePreferencesPatch{Theme: strp("blue")})
	if err != nil || row.Theme != "blue" || st.Users[1].Theme != "blue" {
		t.Fatalf("theme: %+v %v", row, err)
	}
	row, err = h.UpdateProfilePreferences(1, &ProfilePreferencesPatch{})
	if err != nil || row.Theme != "blue" {
		t.Fatalf("empty patch must leave theme: %+v %v", row, err)
	}
	if _, err := h.UpdateProfilePreferences(1, &ProfilePreferencesPatch{Theme: strp("neon")}); !isValidation(err) {
		t.Fatalf("invalid theme: %v", err)
	}
}

func TestChangePassword(t *testing.T) {
	h, st := identityHandler(nil)
	addUser(st, 1, "alice", "viewer")

	if _, err := h.ChangePassword(1, "wrong", "N3w!Passw0rd"); !errors.Is(err, ErrIncorrectPassword) {
		t.Fatalf("wrong current: %v", err)
	}
	if _, err := h.ChangePassword(1, goodPassword, "weak"); !isValidation(err) {
		t.Fatalf("weak new: %v", err)
	}
	if hasCall(st, "UpdateUserPassword") || hasCall(st, "BumpSessionEpoch") {
		t.Fatal("rejected change must not write or revoke sessions")
	}
	st.FailOn("UpdateUserPassword", errBoom)
	if _, err := h.ChangePassword(1, goodPassword, "N3w!Passw0rd"); !errors.Is(err, errBoom) {
		t.Fatalf("write failure: %v", err)
	}
	st.FailOn("UpdateUserPassword", nil)
	st.FailOn("BumpSessionEpoch", errBoom)
	if _, err := h.ChangePassword(1, goodPassword, "N3w!Passw0rd"); !errors.Is(err, errBoom) {
		t.Fatalf("epoch failure: %v", err)
	}
	st.FailOn("BumpSessionEpoch", nil)

	// The epoch-failure attempt above already replaced the password.
	if _, err := h.ChangePassword(1, "N3w!Passw0rd", "An0ther!Passw0rd"); err != nil {
		t.Fatalf("change: %v", err)
	}
	if !security.VerifyPassword("An0ther!Passw0rd", st.Users[1].PasswordHash) {
		t.Fatal("new password does not verify")
	}
	if !hasCall(st, "BumpSessionEpoch") {
		t.Fatal("session epoch not bumped")
	}
}

// ---- admin users ----

func ptrTime(t time.Time) *time.Time { return &t }

type dbTempRow = appdb.TempUserRow

func TestCreateUserAdmin(t *testing.T) {
	h, st := identityHandler(nil)
	r := reqFrom("203.0.113.5")

	for name, args := range map[string][3]string{
		"empty username": {"", goodPassword, "viewer"},
		"empty password": {"bob", "", "viewer"},
		"bad role":       {"bob", goodPassword, "root"},
		"weak password":  {"bob", "weak", "viewer"},
	} {
		if _, err := h.CreateUserAdmin(r, "admin", args[0], args[1], args[2]); !isValidation(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(st.Users) != 0 {
		t.Fatal("a rejected create must not reach the store")
	}

	sum, err := h.CreateUserAdmin(r, "admin", "bob", goodPassword, "manager")
	if err != nil || sum.Username != "bob" || sum.Role != "manager" || !sum.IsActive {
		t.Fatalf("create: %+v %v", sum, err)
	}
	wantAudit(t, st, auditPrefix+"user.create target=bob role=manager")
	if !security.VerifyPassword(goodPassword, st.Users[sum.ID].PasswordHash) {
		t.Fatal("stored hash does not verify the password")
	}

	st.FailOn("CreateUser", errBoom)
	if _, err := h.CreateUserAdmin(r, "admin", "carol", goodPassword, "viewer"); !isValidation(err) || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("store failure maps to 'already exists': %v", err)
	}
	st.FailOn("CreateUser", nil)
	st.FailOn("GetUserByUsername", errBoom)
	if _, err := h.CreateUserAdmin(r, "admin", "dave", goodPassword, "viewer"); !errors.Is(err, errBoom) {
		t.Fatalf("readback failure: %v", err)
	}
}

func TestUpdateUserAdmin(t *testing.T) {
	h, st := identityHandler(nil)
	addUser(st, 2, "bob", "viewer")
	r := reqFrom("203.0.113.5")

	if _, err := h.UpdateUserAdmin(r, "admin", 1, 1, strp("admin"), nil); !errors.Is(err, ErrSelfTarget) {
		t.Fatalf("self target: %v", err)
	}
	if _, err := h.UpdateUserAdmin(r, "admin", 1, 2, nil, nil); !isValidation(err) {
		t.Fatalf("no fields: %v", err)
	}
	if _, err := h.UpdateUserAdmin(r, "admin", 1, 2, strp("root"), nil); !isValidation(err) {
		t.Fatalf("bad role: %v", err)
	}
	if st.Users[2].Role != "viewer" {
		t.Fatal("rejected update changed the role")
	}

	sum, err := h.UpdateUserAdmin(r, "admin", 1, 2, strp("manager"), nil)
	if err != nil || sum.Role != "manager" {
		t.Fatalf("role: %+v %v", sum, err)
	}
	wantAudit(t, st, auditPrefix+"user.change_role target=bob role=manager")

	sum, err = h.UpdateUserAdmin(r, "admin", 1, 2, nil, boolp(false))
	if err != nil || sum.IsActive {
		t.Fatalf("deactivate: %+v %v", sum, err)
	}
	wantAudit(t, st, auditPrefix+"user.deactivate target=bob")
	if _, err = h.UpdateUserAdmin(r, "admin", 1, 2, nil, boolp(true)); err != nil {
		t.Fatal(err)
	}
	wantAudit(t, st, auditPrefix+"user.activate target=bob")

	if _, err = h.UpdateUserAdmin(r, "admin", 1, 2, strp("admin"), boolp(false)); err != nil {
		t.Fatal(err)
	}
	wantAudit(t, st, auditPrefix+"user.update target=bob role=admin isActive=false")

	if _, err := h.UpdateUserAdmin(r, "admin", 1, 77, strp("viewer"), nil); err == nil {
		t.Fatal("unknown target must fail")
	}
	st.FailOn("UpdateUserRole", errBoom)
	if _, err := h.UpdateUserAdmin(r, "admin", 1, 2, strp("viewer"), nil); !errors.Is(err, errBoom) {
		t.Fatalf("role write failure: %v", err)
	}
	st.FailOn("UpdateUserActive", errBoom)
	if _, err := h.UpdateUserAdmin(r, "admin", 1, 2, nil, boolp(true)); !errors.Is(err, errBoom) {
		t.Fatalf("active write failure: %v", err)
	}
	st.FailOn("UpdateUserActive", nil)
	st.FailOn("GetUserByID", errBoom)
	if _, err := h.UpdateUserAdmin(r, "admin", 1, 2, nil, boolp(true)); !errors.Is(err, errBoom) {
		t.Fatalf("readback failure: %v", err)
	}
}

func TestDeleteUserAdmin(t *testing.T) {
	h, st := identityHandler(nil)
	addUser(st, 2, "bob", "viewer")
	r := reqFrom("203.0.113.5")

	if err := h.DeleteUserAdmin(r, "admin", 1, 1); !errors.Is(err, ErrSelfTarget) {
		t.Fatalf("self: %v", err)
	}
	st.FailOn("DeleteUser", errBoom)
	if err := h.DeleteUserAdmin(r, "admin", 1, 2); !errors.Is(err, errBoom) {
		t.Fatalf("store failure: %v", err)
	}
	st.FailOn("DeleteUser", nil)
	if err := h.DeleteUserAdmin(r, "admin", 1, 2); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Users[2]; ok {
		t.Fatal("user not deleted")
	}
	wantAudit(t, st, auditPrefix+"user.delete target=bob")
	if err := h.DeleteUserAdmin(r, "admin", 1, 55); err != nil {
		t.Fatal(err)
	}
	wantAudit(t, st, auditPrefix+"user.delete target_id=55")
}

func TestResetUserPasswordAdmin(t *testing.T) {
	h, st := identityHandler(nil)
	addUser(st, 2, "bob", "viewer")
	r := reqFrom("203.0.113.5")

	if _, err := h.ResetUserPasswordAdmin(r, "admin", 2, "weak"); !isValidation(err) {
		t.Fatalf("weak: %v", err)
	}
	if _, err := h.ResetUserPasswordAdmin(r, "admin", 99, "N3w!Passw0rd"); err == nil {
		t.Fatal("unknown user must fail")
	}
	st.FailOn("UpdateUserPassword", errBoom)
	if _, err := h.ResetUserPasswordAdmin(r, "admin", 2, "N3w!Passw0rd"); !errors.Is(err, errBoom) {
		t.Fatalf("write failure: %v", err)
	}
	st.FailOn("UpdateUserPassword", nil)
	st.FailOn("BumpSessionEpoch", errBoom)
	if _, err := h.ResetUserPasswordAdmin(r, "admin", 2, "N3w!Passw0rd"); !errors.Is(err, errBoom) {
		t.Fatalf("epoch failure: %v", err)
	}
	st.FailOn("BumpSessionEpoch", nil)
	st.FailOn("GetUserByID", errBoom)
	if _, err := h.ResetUserPasswordAdmin(r, "admin", 2, "N3w!Passw0rd"); !errors.Is(err, errBoom) {
		t.Fatalf("lookup failure: %v", err)
	}
	st.FailOn("GetUserByID", nil)

	sum, err := h.ResetUserPasswordAdmin(r, "admin", 2, "N3w!Passw0rd")
	if err != nil || sum.Username != "bob" {
		t.Fatalf("reset: %+v %v", sum, err)
	}
	if !security.VerifyPassword("N3w!Passw0rd", st.Users[2].PasswordHash) || !hasCall(st, "BumpSessionEpoch") {
		t.Fatal("password not replaced or sessions not revoked")
	}
	wantAudit(t, st, auditPrefix+"user.reset_password target=bob")
}

func TestAuditAdmin_NoOpWithoutActorOrRequest(t *testing.T) {
	h, st := identityHandler(nil)
	h.auditAdmin(nil, "admin", "x")
	h.auditAdmin(reqFrom("203.0.113.5"), "", "x")
	if len(st.AuthLogs()) != 0 {
		t.Fatalf("audited without actor: %v", auditReasons(st))
	}
}

func TestListUsers_FilterPageFailCount(t *testing.T) {
	h, st := identityHandler(nil)
	now := time.Now()
	h.SetClock(clock.NewFake(now))
	for i, n := range []string{"alice", "Albert", "bob", "carol"} {
		addUser(st, i+1, n, "viewer")
	}
	st.AuthLogRows = []*models.AuthLog{
		{Username: "bob", Success: false, CreatedAt: now.Add(-time.Hour)},
		{Username: "bob", Success: false, CreatedAt: now.Add(-48 * time.Hour)},
	}

	all, total, err := h.ListUsers("", 1, 2)
	if err != nil || total != 4 || len(all) != 2 || all[0].Username != "alice" {
		t.Fatalf("page 1: %+v total=%d %v", all, total, err)
	}
	pg, _, _ := h.ListUsers("", 2, 2)
	if len(pg) != 2 || pg[0].Username != "bob" || pg[0].FailCount != 1 {
		t.Fatalf("page 2 (only the failure inside 24h counts): %+v", pg)
	}
	hit, total, _ := h.ListUsers("AL", 1, 25)
	if total != 2 || len(hit) != 2 {
		t.Fatalf("case-insensitive filter: %+v", hit)
	}
	far, total, _ := h.ListUsers("", 9, 2)
	if total != 4 || len(far) != 0 {
		t.Fatalf("page past end: %+v", far)
	}
	def, _, _ := h.ListUsers("", 0, 0)
	if len(def) != 4 {
		t.Fatalf("defaults: %+v", def)
	}
	st.FailOn("GetAllUsers", errBoom)
	if _, _, err := h.ListUsers("", 1, 1); !errors.Is(err, errBoom) {
		t.Fatalf("store failure: %v", err)
	}
}

func TestGetUser(t *testing.T) {
	h, st := identityHandler(nil)
	ip := uniqueIP(t)
	u := addUser(st, 1, "alice", "viewer")
	u.LastIP = &ip
	u.Email, u.TOTPEnabled = "a@example.com", true

	d, err := h.GetUser(1)
	if err != nil || d.Email != "a@example.com" || !d.TOTPEnabled || d.IPBlocked {
		t.Fatalf("detail: %+v %v", d, err)
	}
	for i := 0; i < security.LimitCount; i++ {
		security.RL.Register(ip)
	}
	if d, _ = h.GetUser(1); !d.IPBlocked {
		t.Fatal("blocked address not reported")
	}
	if _, err := h.GetUser(9); err == nil {
		t.Fatal("missing user must fail")
	}
	st.FailOn("GetUserByID", errBoom)
	if _, err := h.GetUser(1); !errors.Is(err, errBoom) {
		t.Fatalf("store failure: %v", err)
	}
}

// ---- temporary users ----

func TestTemporaryUsers_CreateListDelete(t *testing.T) {
	h, st := identityHandler(nil)
	now := time.Now()
	h.SetClock(clock.NewFake(now))
	r := reqFrom("203.0.113.5")

	if _, err := h.CreateTemporaryUser(r, "admin", "viewer", "", now.Add(30*time.Second)); !isValidation(err) {
		t.Fatalf("expiry too soon: %v", err)
	}
	cred, err := h.CreateTemporaryUser(r, "admin", "bogus-role", "contractor", now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if cred.Role != "viewer" || !strings.HasPrefix(cred.Username, "guest-") || len(cred.Passphrase) != 16 || cred.Status != "active" || cred.Note != "contractor" {
		t.Fatalf("credential = %+v", cred)
	}
	wantAudit(t, st, auditPrefix+"tempuser.create target="+cred.Username+" role=viewer")

	st.TempUsers[99] = &dbTempRow{ID: 99, Username: "old", Role: "viewer", ExpiresAt: ptrTime(now.Add(-time.Hour))}
	st.TempUsers[98] = &dbTempRow{ID: 98, Username: "locked", Role: "viewer", ExpiresAt: ptrTime(now.Add(time.Hour))}
	list, err := h.ListTemporaryUsers()
	if err != nil || len(list) != 3 {
		t.Fatalf("list: %+v %v", list, err)
	}
	byName := map[string]string{}
	for _, u := range list {
		byName[u.Username] = u.Status
	}
	if byName[cred.Username] != "active" || byName["old"] != "expired" || byName["locked"] != "blocked" {
		t.Fatalf("statuses = %v", byName)
	}

	if err := h.DeleteTemporaryUser(r, "admin", cred.ID); err != nil {
		t.Fatal(err)
	}
	wantAudit(t, st, auditPrefix+"tempuser.delete target_id="+itoa(cred.ID))
	if err := h.DeleteTemporaryUser(r, "admin", cred.ID); !errors.Is(err, ErrTempUserNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	st.FailOn("DeleteTempUser", errBoom)
	if err := h.DeleteTemporaryUser(r, "admin", 98); !errors.Is(err, errBoom) {
		t.Fatalf("delete failure: %v", err)
	}
	st.FailOn("ListTempUsers", errBoom)
	if _, err := h.ListTemporaryUsers(); !errors.Is(err, errBoom) {
		t.Fatalf("list failure: %v", err)
	}
	st.FailOn("CreateTempUser", errBoom)
	if _, err := h.CreateTemporaryUser(r, "admin", "viewer", "", now.Add(time.Hour)); !isValidation(err) {
		t.Fatalf("create failure: %v", err)
	}
}

// ---- security events ----

func TestSecurityEvents(t *testing.T) {
	h, st := identityHandler(nil)
	st.AuthLogRows = []*models.AuthLog{
		{ID: 1, Username: "alice", IP: "1.1.1.1", Success: true, Reason: "ok"},
		{ID: 2, Username: "bob", IP: "2.2.2.2", Success: false, Reason: "bad"},
		{ID: 3, Username: "alice", IP: "1.1.1.1", Success: false, Reason: "bad"},
	}
	ev, total, err := h.ListSecurityEvents("alice", "failure", 1, 10)
	if err != nil || total != 1 || ev[0].ID != 3 || ev[0].Success {
		t.Fatalf("failure filter: %+v %d %v", ev, total, err)
	}
	ev, total, _ = h.ListSecurityEvents("", "success", 1, 10)
	if total != 1 || ev[0].ID != 1 {
		t.Fatalf("success filter: %+v", ev)
	}
	ev, total, _ = h.ListSecurityEvents("", "anything-else", 1, 10)
	if total != 3 || len(ev) != 3 {
		t.Fatalf("unknown outcome must not filter: %+v", ev)
	}
	all, total, _ := h.ListAuditEvents(1, 2)
	if total != 3 || len(all) != 2 {
		t.Fatalf("audit feed: %+v %d", all, total)
	}
	st.FailOn("GetAuthLogs", errBoom)
	if _, _, err := h.ListAuditEvents(1, 2); !errors.Is(err, errBoom) {
		t.Fatalf("store failure: %v", err)
	}
}

func TestUnblockIP(t *testing.T) {
	h, st := identityHandler(&config.Config{})
	target := uniqueIP(t)
	for i := 0; i < security.LimitCount; i++ {
		security.RL.Register(target)
	}
	h.UnblockIP(reqFrom("203.0.113.5"), "admin", target)
	if security.RL.IsBlocked(target) {
		t.Fatal("address still blocked")
	}
	e := wantAudit(t, st, auditPrefix+"ip.unblock target="+target)
	if e.Username != "admin" || e.IP != "203.0.113.5" || !e.Success {
		t.Fatalf("entry = %+v", e)
	}

	other := uniqueIP(t)
	security.RL.Register(other)
	h.UnblockIP(nil, "admin", other)
	h.UnblockIP(reqFrom("203.0.113.5"), "", other)
	if security.RL.Left(other) != security.LimitCount {
		t.Fatal("the limiter must be cleared even when no audit can be written")
	}
	if len(st.AuthLogs()) != 1 {
		t.Fatalf("unexpected audit rows: %v", auditReasons(st))
	}
}
