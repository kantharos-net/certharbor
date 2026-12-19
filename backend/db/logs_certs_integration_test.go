//go:build integration

package db

import (
	"database/sql"
	"fmt"
	"testing"
	"time"

	"certharbor/internal/testutil/pgtest"
	"certharbor/models"
)

func TestAuthLog_FiltersStatsAndLastLogin(t *testing.T) {
	d := openFullDB(t)
	_ = CreateUser(d, "hana", "h", "viewer")
	_ = LogAuth(d, "hana", "192.0.2.1", true, "login")
	_ = LogAuth(d, "hana", "192.0.2.1", false, "bad password")
	_ = LogAuth(d, "hana", "192.0.2.1", false, "bad password")
	_ = LogAuth(d, "ivan", "198.51.100.7", false, "unknown")

	u, _ := GetUserByUsername(d, "hana")
	if u.LastLogin == nil || u.LastIP == nil || *u.LastIP != "192.0.2.1" {
		t.Errorf("successful login did not record last_login/last_ip: %+v", u)
	}

	for _, tc := range []struct {
		name, search, filter string
		wantTotal            int
	}{
		{"no filter", "", "", 4},
		{"failures only", "", "fail", 3},
		{"successes only", "", "ok", 1},
		{"search by username", "ivan", "", 1},
		{"search by ip, case-insensitive", "198.51", "", 1},
		{"search and failures", "hana", "fail", 2},
	} {
		logs, total, err := GetAuthLogs(d, tc.search, tc.filter, 1, 10)
		if err != nil || total != tc.wantTotal || len(logs) != tc.wantTotal {
			t.Errorf("%s: got %d rows total %d err %v, want %d", tc.name, len(logs), total, err, tc.wantTotal)
		}
	}

	ok, fail := GetAuthStats(d)
	if ok != 1 || fail != 3 {
		t.Errorf("GetAuthStats = %d/%d, want 1/3", ok, fail)
	}
	if n := GetFailCount(d, "hana", time.Now().Add(-time.Minute)); n != 2 {
		t.Errorf("GetFailCount recent = %d, want 2", n)
	}
	if n := GetFailCount(d, "hana", time.Now().Add(time.Minute)); n != 0 {
		t.Errorf("GetFailCount future window = %d, want 0", n)
	}
	mine, err := GetUserAuthLogs(d, "hana", 2)
	if err != nil || len(mine) != 2 {
		t.Errorf("GetUserAuthLogs limit 2 = %d, %v", len(mine), err)
	}
	if err := LogAuth(nil, "x", "y", true, "z"); err != nil {
		t.Errorf("LogAuth on nil db = %v, want nil", err)
	}
}

func TestCerts_UpsertOnSerialFiltersAndLookups(t *testing.T) {
	d := openFullDB(t)
	soon := time.Now().Add(24 * time.Hour)
	later := time.Now().Add(48 * time.Hour)
	issued := time.Now().Add(-time.Hour)

	mk := func(name, serial string, exp time.Time) *models.Certificate {
		return &models.Certificate{
			Name: name, Domain: name + ".example.com", CertPath: "/c", KeyPath: "/k",
			IssuedAt: &issued, ExpiresAt: &exp, Serial: serial, KeyType: "EC:P-256", IssueDuration: "720h",
		}
	}
	if err := InsertCert(d, mk("late", "S2", later)); err != nil {
		t.Fatalf("InsertCert: %v", err)
	}
	if err := InsertCert(d, mk("soon", "S1", soon)); err != nil {
		t.Fatalf("InsertCert: %v", err)
	}
	// Same serial again overwrites in place and reactivates.
	_ = UpdateCertStatus(d, 1, "revoked")
	if err := InsertCert(d, mk("late-renamed", "S2", later)); err != nil {
		t.Fatalf("InsertCert upsert: %v", err)
	}

	all, err := GetCerts(d, "")
	if err != nil || len(all) != 2 {
		t.Fatalf("GetCerts = %d, %v, want 2 (upsert must not duplicate)", len(all), err)
	}
	if all[0].Serial != "S1" || all[1].Name != "late-renamed" || all[1].Status != "active" || all[1].IssueDuration != "720h" {
		t.Errorf("GetCerts order/upsert wrong: %+v / %+v", all[0], all[1])
	}

	if err := UpdateCertStatus(d, all[0].ID, "revoked"); err != nil {
		t.Fatalf("UpdateCertStatus: %v", err)
	}
	if rev, _ := GetCerts(d, "revoked"); len(rev) != 1 || rev[0].Serial != "S1" {
		t.Errorf("status filter returned %d rows", len(rev))
	}

	byID, err := GetCert(d, all[1].ID)
	if err != nil || byID == nil || byID.Serial != "S2" {
		t.Errorf("GetCert = %v, %v", byID, err)
	}
	if none, err := GetCert(d, 99999); err != nil || none != nil {
		t.Errorf("GetCert missing = %v, %v", none, err)
	}
	byName, err := GetCertByName(d, "soon")
	if err != nil || byName == nil || byName.Serial != "S1" {
		t.Errorf("GetCertByName = %v, %v", byName, err)
	}
	if none, err := GetCertByName(d, "nope"); err != nil || none != nil {
		t.Errorf("GetCertByName missing = %v, %v", none, err)
	}
	if none, err := GetCertBySerial(d, "nope"); err != nil || none != nil {
		t.Errorf("GetCertBySerial missing = %v, %v", none, err)
	}
}

func TestHistory_FilterByActionsAndCert(t *testing.T) {
	d := openFullDB(t)
	for i, a := range []string{"issue", "renew", "revoke", "issue"} {
		cert := "a"
		if i == 3 {
			cert = "b"
		}
		if err := InsertHistory(d, a, cert, cert+".example.com", fmt.Sprintf("detail %d", i), "admin", "admin"); err != nil {
			t.Fatalf("InsertHistory: %v", err)
		}
	}
	for _, tc := range []struct {
		name    string
		actions []string
		cert    string
		want    int
	}{
		{"everything", nil, "", 4},
		{"one action", []string{"issue"}, "", 2},
		{"two actions", []string{"issue", "renew"}, "", 3},
		{"cert only", nil, "b", 1},
		{"action and cert", []string{"issue"}, "a", 1},
		{"no match", []string{"revoke"}, "b", 0},
	} {
		list, total, err := GetHistory(d, tc.actions, tc.cert, 1, 10)
		if err != nil || total != tc.want || len(list) != tc.want {
			t.Errorf("%s: got %d rows total %d err %v, want %d", tc.name, len(list), total, err, tc.want)
		}
	}
	list, _, _ := GetHistory(d, nil, "", 1, 10)
	if list[0].Details != "detail 3" || list[0].Username != "admin" {
		t.Errorf("newest first expected, got %+v", list[0])
	}
}

// Every query function must surface a database failure instead of returning
// an empty success. A closed handle makes each statement fail.
func TestQueries_ReportErrorsFromAClosedDatabase(t *testing.T) {
	d := openFullDB(t)
	// A separate handle is closed so pgtest's cleanup of d is not disturbed.
	dead, err := sql.Open("postgres", pgtest.DSN())
	if err != nil {
		t.Fatal(err)
	}
	_ = dead.Close()
	_ = d
	ctx := t.Context()
	checks := map[string]error{
		"GetCerts":                 func() error { _, e := GetCerts(dead, ""); return e }(),
		"GetCert":                  func() error { _, e := GetCert(dead, 1); return e }(),
		"InsertCert":               InsertCert(dead, &models.Certificate{}),
		"UpdateCertStatus":         UpdateCertStatus(dead, 1, "x"),
		"GetCertByName":            func() error { _, e := GetCertByName(dead, "x"); return e }(),
		"InsertHistory":            InsertHistory(dead, "a", "b", "c", "d", "e", "f"),
		"GetHistory":               func() error { _, _, e := GetHistory(dead, nil, "", 1, 1); return e }(),
		"GetAuthLogs":              func() error { _, _, e := GetAuthLogs(dead, "", "", 1, 1); return e }(),
		"GetUserAuthLogs":          func() error { _, e := GetUserAuthLogs(dead, "x", 1); return e }(),
		"GetAllUsers":              func() error { _, e := GetAllUsers(dead); return e }(),
		"GetUserByID":              func() error { _, e := GetUserByID(dead, 1); return e }(),
		"GetUserByUsername":        func() error { _, e := GetUserByUsername(dead, "x"); return e }(),
		"ReplaceRecoveryCodes":     ReplaceRecoveryCodes(dead, 1, []string{"x"}),
		"GetUnusedRecoveryCodes":   func() error { _, e := GetUnusedRecoveryCodes(dead, 1); return e }(),
		"DisableUserTOTP":          DisableUserTOTP(dead, 1),
		"DeleteUser":               DeleteUser(dead, 1),
		"ListTempUsers":            func() error { _, e := ListTempUsers(dead); return e }(),
		"DeleteTempUser":           func() error { _, e := DeleteTempUser(dead, 1); return e }(),
		"ExpireOverdueTempUsers":   func() error { _, e := ExpireOverdueTempUsers(dead); return e }(),
		"GetACMECerts":             func() error { _, e := GetACMECerts(ctx, dead); return e }(),
		"GetACMECertsForRenewal":   func() error { _, e := GetACMECertsForRenewal(ctx, dead); return e }(),
		"ListACMELogsPaged":        func() error { _, _, e := ListACMELogsPaged(ctx, dead, "", 1, 1); return e }(),
		"GetACMELogs":              func() error { _, e := GetACMELogs(ctx, dead, "d", 1); return e }(),
		"GetNotificationLogs":      func() error { _, e := GetNotificationLogs(ctx, dead, 1); return e }(),
		"GetNotificationSettings":  func() error { _, e := GetNotificationSettings(ctx, dead); return e }(),
		"ListTargets":              func() error { _, e := ListTargets(ctx, dead); return e }(),
		"ListEnabledBindings":      func() error { _, e := ListEnabledBindings(ctx, dead); return e }(),
		"ListAllBindings":          func() error { _, e := ListAllBindings(ctx, dead); return e }(),
		"LatestRun":                func() error { _, e := LatestRun(ctx, dead, "x"); return e }(),
		"InitSchema":               InitSchema(dead),
		"InitACMESchema":           InitACMESchema(dead),
		"InitNotificationSchema":   InitNotificationSchema(dead),
		"InitDeliverySchema":       InitDeliverySchema(dead),
		"GetTargetByName":          func() error { _, e := GetTargetByName(ctx, dead, "x"); return e }(),
		"GetTOTPLastStep":          func() error { _, e := GetTOTPLastStep(ctx, dead, 1); return e }(),
		"UpsertOIDCUser":           func() error { _, e := UpsertOIDCUser(dead, "x", "y", "viewer", true); return e }(),
		"UpsertOIDCUserNoSync":     func() error { _, e := UpsertOIDCUser(dead, "x", "y", "viewer", false); return e }(),
		"GetACMECertByDomain":      func() error { _, e := GetACMECertByDomain(ctx, dead, "x"); return e }(),
		"GetACMECert":              func() error { _, e := GetACMECert(ctx, dead, 1); return e }(),
		"GetACMESettings":          func() error { _, e := GetACMESettings(ctx, dead); return e }(),
		"GetCertBySerial":          func() error { _, e := GetCertBySerial(dead, "x"); return e }(),
		"AddNotificationLog":       AddNotificationLog(ctx, dead, &models.NotificationLog{}),
		"SaveNotificationSettings": SaveNotificationSettings(ctx, dead, &models.NotificationSettings{}),
		"UpsertTarget":             UpsertTarget(ctx, dead, &models.DeliveryTarget{}),
		"UpsertBinding":            UpsertBinding(ctx, dead, &models.DeliveryBinding{}),
		"RecordRun":                RecordRun(ctx, dead, &models.DeliveryRun{}),
	}
	for name, err := range checks {
		if err == nil {
			t.Errorf("%s returned nil error on a closed database", name)
		}
	}
	// Best-effort helpers must not panic and must report zero values.
	if n := GetFailCount(dead, "x", time.Now()); n != 0 {
		t.Errorf("GetFailCount on closed db = %d", n)
	}
	if ok, fail := GetAuthStats(dead); ok != 0 || fail != 0 {
		t.Errorf("GetAuthStats on closed db = %d/%d", ok, fail)
	}
	if ACMECertExists(ctx, dead, "x") || NotificationEventExists(ctx, dead, "x") {
		t.Error("existence helpers must report false on a closed db")
	}
	if GetACMECertCount(ctx, dead) != 0 {
		t.Error("GetACMECertCount on closed db != 0")
	}
	AddACMELog(ctx, dead, "x", "y", "z")
	GetACMEStats(ctx, dead)
}
