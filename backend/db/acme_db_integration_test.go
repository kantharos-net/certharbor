//go:build integration

package db

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"certharbor/internal/testutil/pgtest"
	"certharbor/models"
)

// openFullDB initialises every schema the db package owns on the shared
// integration database; cleanup truncates all tables afterwards.
func openFullDB(t *testing.T) *sql.DB {
	t.Helper()
	return pgtest.OpenDB(t, func(d *sql.DB) error {
		for _, init := range []func(*sql.DB) error{InitSchema, InitACMESchema, InitNotificationSchema, InitDeliverySchema} {
			if err := init(d); err != nil {
				return err
			}
		}
		return nil
	})
}

func TestACMECert_LifecycleAndRenewalSelection(t *testing.T) {
	d := openFullDB(t)
	ctx := context.Background()

	if ACMECertExists(ctx, d, "a.example.com") {
		t.Fatal("ACMECertExists true on empty table")
	}
	id, err := CreateACMECert(ctx, d, "a.example.com", "ops@example.com", "cloudflare", true)
	if err != nil {
		t.Fatalf("CreateACMECert: %v", err)
	}
	if _, err := CreateACMECert(ctx, d, "a.example.com", "x", "http01", true); err == nil {
		t.Error("duplicate domain accepted, want unique violation")
	}

	got, err := GetACMECert(ctx, d, id)
	if err != nil || got == nil {
		t.Fatalf("GetACMECert: %v, %v", got, err)
	}
	if got.Status != "pending" || got.Provider != "cloudflare" || !got.AutoRenew {
		t.Errorf("new cert = %+v, want pending/cloudflare/auto-renew", got)
	}
	if missing, err := GetACMECert(ctx, d, id+999); err != nil || missing != nil {
		t.Errorf("GetACMECert missing = %v, %v, want nil, nil", missing, err)
	}

	if err := UpdateACMECertStatus(ctx, d, id, "error", "dns failed"); err != nil {
		t.Fatalf("UpdateACMECertStatus: %v", err)
	}
	got, _ = GetACMECert(ctx, d, id)
	if got.Status != "error" || got.LastError != "dns failed" {
		t.Errorf("after status update = %q/%q", got.Status, got.LastError)
	}

	issued := time.Now().Add(-time.Hour)
	soon := time.Now().Add(10 * 24 * time.Hour)
	if err := UpdateACMECertPaths(ctx, d, id, "/c.pem", "/k.pem", &issued, &soon); err != nil {
		t.Fatalf("UpdateACMECertPaths: %v", err)
	}
	got, _ = GetACMECert(ctx, d, id)
	if got.Status != "active" || got.LastError != "" || got.CertPath != "/c.pem" || got.ExpiresAt == nil {
		t.Errorf("after paths update = %+v, want active with paths and cleared error", got)
	}

	byDomain, err := GetACMECertByDomain(ctx, d, "a.example.com")
	if err != nil || byDomain == nil || byDomain.ID != id {
		t.Errorf("GetACMECertByDomain = %v, %v", byDomain, err)
	}
	if none, err := GetACMECertByDomain(ctx, d, "nope.example.com"); err != nil || none != nil {
		t.Errorf("GetACMECertByDomain missing = %v, %v", none, err)
	}
	if !ACMECertExists(ctx, d, "a.example.com") {
		t.Error("ACMECertExists false after create")
	}

	// A second cert expiring far out must not be picked for renewal; a third
	// with auto-renew off must not either.
	farID, _ := CreateACMECert(ctx, d, "far.example.com", "", "http01", true)
	far := time.Now().Add(90 * 24 * time.Hour)
	_ = UpdateACMECertPaths(ctx, d, farID, "/c", "/k", &issued, &far)
	offID, _ := CreateACMECert(ctx, d, "off.example.com", "", "http01", true)
	_ = UpdateACMECertPaths(ctx, d, offID, "/c", "/k", &issued, &soon)
	if err := UpdateACMECertAutoRenew(ctx, d, offID, false); err != nil {
		t.Fatalf("UpdateACMECertAutoRenew: %v", err)
	}

	due, err := GetACMECertsForRenewal(ctx, d)
	if err != nil {
		t.Fatalf("GetACMECertsForRenewal: %v", err)
	}
	if len(due) != 1 || due[0].Domain != "a.example.com" {
		t.Errorf("renewal candidates = %d, want only a.example.com", len(due))
	}

	all, err := GetACMECerts(ctx, d)
	if err != nil || len(all) != 3 {
		t.Fatalf("GetACMECerts = %d certs, %v, want 3", len(all), err)
	}
	if GetACMECertCount(ctx, d) != 3 {
		t.Errorf("GetACMECertCount = %d, want 3", GetACMECertCount(ctx, d))
	}

	total, active, expiring, expired := GetACMEStats(ctx, d)
	if total != 3 || active != 3 || expiring != 2 || expired != 0 {
		t.Errorf("stats = %d/%d/%d/%d, want 3/3/2/0", total, active, expiring, expired)
	}

	if err := DeleteACMECert(ctx, d, id); err != nil {
		t.Fatalf("DeleteACMECert: %v", err)
	}
	if got, _ := GetACMECert(ctx, d, id); got != nil {
		t.Error("cert still present after delete")
	}
}

func TestACMESettings_DefaultThenUpsertRoundTrip(t *testing.T) {
	d := openFullDB(t)
	ctx := context.Background()

	def, err := GetACMESettings(ctx, d)
	if err != nil || def.Provider != "http01" || def.R53Region != "us-east-1" {
		t.Fatalf("default settings = %+v, %v", def, err)
	}

	want := &models.ACMESettings{
		Email: "ops@example.com", Provider: "route53", CFToken: "cf", CFZoneID: "zone",
		R53KeyID: "AKIA", R53SecretKey: "sek", R53Region: "eu-west-1",
	}
	if err := SaveACMESettings(ctx, d, want); err != nil {
		t.Fatalf("SaveACMESettings: %v", err)
	}
	want.Provider = "cloudflare"
	if err := SaveACMESettings(ctx, d, want); err != nil {
		t.Fatalf("second SaveACMESettings: %v", err)
	}
	got, err := GetACMESettings(ctx, d)
	if err != nil {
		t.Fatalf("GetACMESettings: %v", err)
	}
	if got.Provider != "cloudflare" || got.Email != want.Email || got.R53SecretKey != "sek" || got.R53Region != "eu-west-1" || got.CFZoneID != "zone" {
		t.Errorf("round trip = %+v", got)
	}

	// With the singleton row gone the getter falls back to the default.
	if _, err := d.ExecContext(ctx, `DELETE FROM le_settings`); err != nil {
		t.Fatal(err)
	}
	if got, err := GetACMESettings(ctx, d); err != nil || got.Provider != "http01" {
		t.Errorf("settings after delete = %+v, %v", got, err)
	}
}

func TestACMELogs_FilterByDomainAndLimit(t *testing.T) {
	d := openFullDB(t)
	ctx := context.Background()

	AddACMELog(ctx, d, "a.example.com", "issue", "one")
	AddACMELog(ctx, d, "b.example.com", "renew", "two")
	AddACMELog(ctx, d, "a.example.com", "error", "three")

	all, err := GetACMELogs(ctx, d, "", 10)
	if err != nil || len(all) != 3 {
		t.Fatalf("GetACMELogs all = %d, %v, want 3", len(all), err)
	}
	onlyA, err := GetACMELogs(ctx, d, "a.example.com", 10)
	if err != nil || len(onlyA) != 2 {
		t.Fatalf("GetACMELogs a = %d, %v, want 2", len(onlyA), err)
	}
	limited, _ := GetACMELogs(ctx, d, "", 1)
	if len(limited) != 1 {
		t.Errorf("limit 1 returned %d rows", len(limited))
	}

	page, total, err := ListACMELogsPaged(ctx, d, "a.example.com", 1, 10)
	if err != nil || total != 2 || len(page) != 2 {
		t.Errorf("ListACMELogsPaged a = %d rows total %d, %v", len(page), total, err)
	}
	if _, total, _ := ListACMELogsPaged(ctx, d, "", 2, 2); total != 3 {
		t.Errorf("ListACMELogsPaged unfiltered total = %d, want 3", total)
	}
}
