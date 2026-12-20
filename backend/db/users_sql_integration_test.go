//go:build integration

package db

import (
	"testing"
	"time"
)

func TestUsers_ProfileFieldsListAndPassword(t *testing.T) {
	d := openFullDB(t)
	if err := CreateUser(d, "bob", "hash1", "manager"); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	u, _ := GetUserByUsername(d, "bob")
	if u == nil {
		t.Fatal("bob missing")
	}
	if got, err := GetUserByUsername(d, "ghost"); err != nil || got != nil {
		t.Errorf("GetUserByUsername missing = %v, %v, want nil, nil", got, err)
	}

	if err := UpdateUserInfo(d, u.ID, "Bob B", "bob@example.com"); err != nil {
		t.Fatalf("UpdateUserInfo: %v", err)
	}
	if err := UpdateUserTheme(d, u.ID, "light"); err != nil {
		t.Fatalf("UpdateUserTheme: %v", err)
	}
	if err := UpdateUserPassword(d, u.ID, "hash2"); err != nil {
		t.Fatalf("UpdateUserPassword: %v", err)
	}
	got, err := GetUserByID(d, u.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if got.DisplayName != "Bob B" || got.Email != "bob@example.com" || got.Theme != "light" || got.PasswordHash != "hash2" {
		t.Errorf("profile after updates = %+v", got)
	}

	if _, err := GetUserByID(d, u.ID+1000); err == nil {
		t.Error("GetUserByID on a missing id returned no error")
	}

	_ = CreateUser(d, "amy", "h", "admin")
	all, err := GetAllUsers(d)
	if err != nil {
		t.Fatalf("GetAllUsers: %v", err)
	}
	// The seeded admin from InitSchema plus bob and amy, ordered by id.
	if len(all) != 3 || all[1].Username != "bob" || all[2].Username != "amy" {
		t.Errorf("GetAllUsers order/len wrong: %d users", len(all))
	}
}

func TestUsers_ActiveToggleAndEpoch(t *testing.T) {
	d := openFullDB(t)
	_ = CreateUser(d, "carl", "h", "viewer")
	u, _ := GetUserByUsername(d, "carl")

	if err := UpdateUserActive(d, u.ID, false); err != nil {
		t.Fatalf("deactivate: %v", err)
	}
	off, _ := GetUserByUsername(d, "carl")
	if off.IsActive || off.SessionEpoch != u.SessionEpoch+1 {
		t.Errorf("deactivate: active=%v epoch=%d, want inactive and epoch+1", off.IsActive, off.SessionEpoch)
	}
	if err := UpdateUserActive(d, u.ID, true); err != nil {
		t.Fatalf("reactivate: %v", err)
	}
	on, _ := GetUserByUsername(d, "carl")
	if !on.IsActive || on.SessionEpoch != off.SessionEpoch {
		t.Errorf("reactivate: active=%v epoch=%d, want active and unchanged epoch", on.IsActive, on.SessionEpoch)
	}
}

func TestUsers_TOTPEnableDisableClearsSecretsAndCodes(t *testing.T) {
	d := openFullDB(t)
	_ = CreateUser(d, "dina", "h", "viewer")
	u, _ := GetUserByUsername(d, "dina")

	if err := UpdateUserTOTPPending(d, u.ID, "PENDING"); err != nil {
		t.Fatalf("UpdateUserTOTPPending: %v", err)
	}
	p, _ := GetUserByUsername(d, "dina")
	if p.TOTPPendingSecret != "PENDING" || p.TOTPEnabled {
		t.Errorf("pending state = %+v", p)
	}
	if err := EnableUserTOTP(d, u.ID, "SECRET"); err != nil {
		t.Fatalf("EnableUserTOTP: %v", err)
	}
	if err := ReplaceRecoveryCodes(d, u.ID, []string{"h1", "h2"}); err != nil {
		t.Fatalf("ReplaceRecoveryCodes: %v", err)
	}
	e, _ := GetUserByUsername(d, "dina")
	if !e.TOTPEnabled || e.TOTPSecret != "SECRET" || e.TOTPPendingSecret != "" {
		t.Errorf("enabled state = %+v", e)
	}

	if err := DisableUserTOTP(d, u.ID); err != nil {
		t.Fatalf("DisableUserTOTP: %v", err)
	}
	off, _ := GetUserByUsername(d, "dina")
	if off.TOTPEnabled || off.TOTPSecret != "" {
		t.Errorf("disabled state = %+v", off)
	}
	codes, _ := GetUnusedRecoveryCodes(d, u.ID)
	if len(codes) != 0 {
		t.Errorf("%d recovery codes survived disabling TOTP", len(codes))
	}
}

func TestUsers_RecoveryCodeUseIsOneShot(t *testing.T) {
	d := openFullDB(t)
	_ = CreateUser(d, "ed", "h", "viewer")
	u, _ := GetUserByUsername(d, "ed")
	_ = ReplaceRecoveryCodes(d, u.ID, []string{"a", "b"})
	codes, _ := GetUnusedRecoveryCodes(d, u.ID)
	if len(codes) != 2 {
		t.Fatalf("codes = %d, want 2", len(codes))
	}
	var first int
	for id := range codes {
		first = id
		break
	}
	if err := UseRecoveryCode(d, first); err != nil {
		t.Fatalf("UseRecoveryCode: %v", err)
	}
	if err := UseRecoveryCode(d, first); err != nil {
		t.Fatalf("second UseRecoveryCode: %v", err)
	}
	left, _ := GetUnusedRecoveryCodes(d, u.ID)
	if len(left) != 1 {
		t.Errorf("unused codes after use = %d, want 1", len(left))
	}

	// Replacing swaps the whole set, including used codes.
	_ = ReplaceRecoveryCodes(d, u.ID, []string{"c"})
	if fresh, _ := GetUnusedRecoveryCodes(d, u.ID); len(fresh) != 1 {
		t.Errorf("codes after replace = %d, want 1", len(fresh))
	}
}

func TestUsers_DeleteRemovesAuthLogButNotOtherUsers(t *testing.T) {
	d := openFullDB(t)
	_ = CreateUser(d, "fay", "h", "viewer")
	_ = CreateUser(d, "gus", "h", "viewer")
	fay, _ := GetUserByUsername(d, "fay")
	_ = LogAuth(d, "fay", "192.0.2.1", false, "bad")
	_ = LogAuth(d, "gus", "192.0.2.2", false, "bad")

	if err := DeleteUser(d, fay.ID); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if got, _ := GetUserByUsername(d, "fay"); got != nil {
		t.Error("fay still exists")
	}
	if logs, _ := GetUserAuthLogs(d, "fay", 10); len(logs) != 0 {
		t.Errorf("fay auth log survived: %d rows", len(logs))
	}
	if logs, _ := GetUserAuthLogs(d, "gus", 10); len(logs) != 1 {
		t.Errorf("gus auth log rows = %d, want 1", len(logs))
	}
	if err := DeleteUser(d, 987654); err != nil {
		t.Errorf("DeleteUser on missing id: %v", err)
	}
}

func TestTempUsers_CreateListExpireDelete(t *testing.T) {
	d := openFullDB(t)
	past := time.Now().Add(-time.Hour)
	future := time.Now().Add(time.Hour)

	expiredID, err := CreateTempUser(d, "tmp-old", "h", "admin", past, "contractor")
	if err != nil {
		t.Fatalf("CreateTempUser: %v", err)
	}
	liveID, _ := CreateTempUser(d, "tmp-new", "h", "viewer", future, "")
	_ = CreateUser(d, "regular", "h", "viewer")

	list, err := ListTempUsers(d)
	if err != nil || len(list) != 2 {
		t.Fatalf("ListTempUsers = %d, %v, want 2 (regular users excluded)", len(list), err)
	}

	n, err := ExpireOverdueTempUsers(d)
	if err != nil || n != 1 {
		t.Fatalf("ExpireOverdueTempUsers = %d, %v, want 1", n, err)
	}
	if again, _ := ExpireOverdueTempUsers(d); again != 0 {
		t.Errorf("second expiry pass touched %d rows, want 0", again)
	}
	old, _ := GetUserByUsername(d, "tmp-old")
	if old.IsActive {
		t.Error("expired temp user still active")
	}
	live, _ := GetUserByUsername(d, "tmp-new")
	if !live.IsActive {
		t.Error("unexpired temp user was deactivated")
	}

	_ = LogAuth(d, "tmp-old", "192.0.2.9", false, "x")
	if ok, err := DeleteTempUser(d, expiredID); !ok || err != nil {
		t.Fatalf("DeleteTempUser = %v, %v, want true", ok, err)
	}
	if logs, _ := GetUserAuthLogs(d, "tmp-old", 10); len(logs) != 0 {
		t.Error("auth log of deleted temp user survived")
	}
	if ok, err := DeleteTempUser(d, expiredID); ok || err != nil {
		t.Errorf("repeat DeleteTempUser = %v, %v, want false, nil", ok, err)
	}
	reg, _ := GetUserByUsername(d, "regular")
	if ok, _ := DeleteTempUser(d, reg.ID); ok {
		t.Error("DeleteTempUser removed a non-temporary account")
	}
	_ = liveID
}
