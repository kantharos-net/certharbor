package handlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"certharbor/acme"
	"certharbor/config"
	"certharbor/internal/testutil"
	"certharbor/internal/testutil/storefake"
	"certharbor/models"
)

// missingACMEStore reports an absent ACME row the way certharbor/db does for
// some lookups: (nil, nil) instead of sql.ErrNoRows.
type missingACMEStore struct{ *storefake.FakeStore }

func (missingACMEStore) GetACMECert(context.Context, int) (*models.ACMECertificate, error) {
	return nil, nil
}

func acmeHandler(st *storefake.FakeStore, iss *testutil.FakeIssuer, suffixes ...string) *Handler {
	h := newMinimalHandler(&config.Config{ACMEDirectoryURL: "https://acme.test/dir", AllowedDomainSuffixes: suffixes})
	h.SetStore(st)
	if iss != nil {
		h.SetIssuer(iss)
	}
	return h
}

// waitFor polls cond because the issue and renew paths finish in a safeGo
// goroutine that outlives the call under test.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestACMEList_SummariesStripPathsAndPropagateErrors(t *testing.T) {
	exp := time.Now().Add(time.Hour)
	st := &storefake.FakeStore{ACMECerts: map[int]*models.ACMECertificate{
		1: {ID: 1, Domain: "a.example.com", Email: "a@example.com", Provider: "http01", Status: "valid", AutoRenew: true, ExpiresAt: &exp, CertPath: "/secret/c.pem", KeyPath: "/secret/k.pem"},
		2: {ID: 2, Domain: "b.example.com", Status: "error", LastError: "boom"},
	}}
	h := acmeHandler(st, nil)

	got, err := h.ListACMECertificateSummaries(context.Background())
	if err != nil || len(got) != 2 {
		t.Fatalf("list = %+v, %v", got, err)
	}
	if got[0].Domain != "a.example.com" || !got[0].AutoRenew || got[0].ExpiresAt == nil || got[1].LastError != "boom" {
		t.Errorf("summaries = %+v", got)
	}

	one, err := h.GetACMECertificateSummary(context.Background(), 2)
	if err != nil || one == nil || one.Domain != "b.example.com" {
		t.Fatalf("get = %+v, %v", one, err)
	}

	st.FailOn("GetACMECerts", errors.New("db down"))
	if _, err := h.ListACMECertificateSummaries(context.Background()); err == nil {
		t.Error("list must surface the store error")
	}
	if _, err := h.GetACMECertificateSummary(context.Background(), 99); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("unknown id err = %v, want sql.ErrNoRows", err)
	}
}

func TestACMEIssueOptions_DefaultsAndConfiguredFlags(t *testing.T) {
	st := &storefake.FakeStore{}
	h := acmeHandler(st, nil, "example.com")

	opts, err := h.FetchACMEIssueOptions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if opts.DefaultProvider != "http01" || opts.CloudflareConfigured || opts.Route53Configured || len(opts.Providers) != 3 ||
		len(opts.AllowedDomainSuffixes) != 1 {
		t.Errorf("defaults = %+v", opts)
	}

	st.ACMESettings = &models.ACMESettings{Email: "ops@example.com", Provider: "route53", CFToken: "tok", R53KeyID: "AKIA"}
	opts, err = h.FetchACMEIssueOptions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if opts.DefaultEmail != "ops@example.com" || opts.DefaultProvider != "route53" || !opts.CloudflareConfigured || !opts.Route53Configured {
		t.Errorf("seeded = %+v", opts)
	}

	st.FailOn("GetACMESettings", errors.New("db down"))
	if _, err := h.FetchACMEIssueOptions(context.Background()); err == nil {
		t.Error("settings error must surface")
	}
}

func TestIssueACMECertificate_SuccessRoundTripsThroughIssuer(t *testing.T) {
	issued := time.Now()
	expires := issued.Add(90 * 24 * time.Hour)
	st := &storefake.FakeStore{ACMESettings: &models.ACMESettings{CFToken: "tok", CFZoneID: "zone"}}
	iss := &testutil.FakeIssuer{Result: &acme.ACMEResult{CertPath: "/c.pem", KeyPath: "/k.pem", IssuedAt: &issued, ExpiresAt: &expires}}
	h := acmeHandler(st, iss, "example.com")

	got, err := h.IssueACMECertificate(context.Background(), "  app.example.com ", " ops@example.com ", "cloudflare", true)
	if err != nil || got == nil {
		t.Fatalf("issue = %+v, %v", got, err)
	}
	if got.Domain != "app.example.com" || got.Email != "ops@example.com" || got.Provider != "cloudflare" || !got.AutoRenew {
		t.Errorf("summary = %+v", got)
	}

	waitFor(t, "issuance to be recorded", func() bool { return len(st.PathUpdates()) == 1 })
	calls := iss.Calls()
	if len(calls) != 1 || calls[0].Domain != "app.example.com" || calls[0].CFToken != "tok" || calls[0].CFZoneID != "zone" ||
		calls[0].DirectoryURL != "https://acme.test/dir" {
		t.Errorf("issuer calls = %+v", calls)
	}
	if p := st.PathUpdates()[0]; p.CertPath != "/c.pem" || p.KeyPath != "/k.pem" {
		t.Errorf("paths = %+v", p)
	}
	waitFor(t, "success log", func() bool {
		logs := st.ACMELogs()
		return len(logs) == 2 && logs[1].Message == "Certificate issued successfully"
	})
}

func TestIssueACMECertificate_ValidationAndStoreErrors(t *testing.T) {
	ctx := context.Background()
	var ve *ValidationError

	t.Run("missing fields", func(t *testing.T) {
		h := acmeHandler(&storefake.FakeStore{}, &testutil.FakeIssuer{})
		for _, c := range [][2]string{{"", "a@b.c"}, {"a.example.com", " "}} {
			if _, err := h.IssueACMECertificate(ctx, c[0], c[1], "http01", false); !errors.As(err, &ve) {
				t.Errorf("(%q,%q) err = %v, want ValidationError", c[0], c[1], err)
			}
		}
	})
	t.Run("outside allowed suffixes", func(t *testing.T) {
		h := acmeHandler(&storefake.FakeStore{}, &testutil.FakeIssuer{}, "example.com")
		if _, err := h.IssueACMECertificate(ctx, "evil.other.org", "a@b.c", "http01", false); !errors.As(err, &ve) {
			t.Errorf("err = %v, want ValidationError", err)
		}
	})
	t.Run("duplicate domain", func(t *testing.T) {
		st := &storefake.FakeStore{ACMECerts: map[int]*models.ACMECertificate{1: {ID: 1, Domain: "a.example.com"}}}
		iss := &testutil.FakeIssuer{}
		_, err := acmeHandler(st, iss).IssueACMECertificate(ctx, "a.example.com", "a@b.c", "http01", false)
		if !errors.As(err, &ve) || !strings.Contains(err.Error(), "already exists") {
			t.Errorf("err = %v", err)
		}
		if len(iss.Calls()) != 0 {
			t.Error("issuer must not run for a rejected request")
		}
	})
	t.Run("settings error", func(t *testing.T) {
		st := &storefake.FakeStore{}
		st.FailOn("GetACMESettings", errors.New("db down"))
		if _, err := acmeHandler(st, &testutil.FakeIssuer{}).IssueACMECertificate(ctx, "a.example.com", "a@b.c", "http01", false); err == nil {
			t.Error("want error")
		}
	})
	t.Run("create error is wrapped", func(t *testing.T) {
		st := &storefake.FakeStore{}
		boom := errors.New("insert failed")
		st.FailOn("CreateACMECert", boom)
		_, err := acmeHandler(st, &testutil.FakeIssuer{}).IssueACMECertificate(ctx, "a.example.com", "a@b.c", "http01", false)
		if !errors.Is(err, boom) || !strings.Contains(err.Error(), "failed to create record") {
			t.Errorf("err = %v", err)
		}
	})
}

func TestIssueACMECertificate_IssuerFailureMarksRowErrored(t *testing.T) {
	st := &storefake.FakeStore{}
	iss := &testutil.FakeIssuer{Err: errors.New("rate limited")}

	if _, err := acmeHandler(st, iss).IssueACMECertificate(context.Background(), "a.example.com", "a@b.c", "http01", false); err != nil {
		t.Fatal(err)
	}

	waitFor(t, "error status", func() bool { return len(st.StatusUpdates()) == 1 })
	if su := st.StatusUpdates()[0]; su.Status != "error" || su.LastErr != "rate limited" {
		t.Errorf("status = %+v", su)
	}
	if len(st.PathUpdates()) != 0 {
		t.Error("paths must not be written on failure")
	}
}

func TestRenewACMECertificate(t *testing.T) {
	ctx := context.Background()
	issued := time.Now()
	seed := func() *storefake.FakeStore {
		return &storefake.FakeStore{
			ACMECerts:    map[int]*models.ACMECertificate{5: {ID: 5, Domain: "a.example.com", Email: "a@b.c", Provider: "http01", Status: "valid"}},
			ACMESettings: &models.ACMESettings{CFToken: "tok"},
		}
	}

	t.Run("success sets pending then records paths", func(t *testing.T) {
		st := seed()
		iss := &testutil.FakeIssuer{Result: &acme.ACMEResult{CertPath: "/c", KeyPath: "/k", IssuedAt: &issued, ExpiresAt: &issued}}
		got, err := acmeHandler(st, iss, "example.com").RenewACMECertificate(ctx, 5)
		if err != nil || got == nil || got.ID != 5 {
			t.Fatalf("renew = %+v, %v", got, err)
		}
		waitFor(t, "paths", func() bool { return len(st.PathUpdates()) == 1 })
		if su := st.StatusUpdates(); len(su) == 0 || su[0].Status != "pending" {
			t.Errorf("first status update = %+v, want pending", su)
		}
	})
	t.Run("issuer failure marks error", func(t *testing.T) {
		st := seed()
		iss := &testutil.FakeIssuer{Err: errors.New("nope")}
		if _, err := acmeHandler(st, iss).RenewACMECertificate(ctx, 5); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "error status", func() bool {
			su := st.StatusUpdates()
			return len(su) == 2 && su[1].Status == "error" && su[1].LastErr == "nope"
		})
	})
	t.Run("unknown id is a store error", func(t *testing.T) {
		if _, err := acmeHandler(seed(), &testutil.FakeIssuer{}).RenewACMECertificate(ctx, 99); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("nil row returns nil nil", func(t *testing.T) {
		h := acmeHandler(seed(), &testutil.FakeIssuer{})
		h.SetStore(missingACMEStore{seed()})
		if got, err := h.RenewACMECertificate(ctx, 5); got != nil || err != nil {
			t.Errorf("got %+v, %v", got, err)
		}
	})
	t.Run("name outside policy cannot renew", func(t *testing.T) {
		iss := &testutil.FakeIssuer{}
		var ve *ValidationError
		if _, err := acmeHandler(seed(), iss, "other.org").RenewACMECertificate(ctx, 5); !errors.As(err, &ve) {
			t.Errorf("err = %v, want ValidationError", err)
		}
		if len(iss.Calls()) != 0 {
			t.Error("issuer must not run")
		}
	})
	t.Run("settings error", func(t *testing.T) {
		st := seed()
		st.FailOn("GetACMESettings", errors.New("db down"))
		if _, err := acmeHandler(st, &testutil.FakeIssuer{}).RenewACMECertificate(ctx, 5); err == nil {
			t.Error("want error")
		}
	})
}

func TestDeleteACMECertificate(t *testing.T) {
	ctx := context.Background()
	st := &storefake.FakeStore{ACMECerts: map[int]*models.ACMECertificate{3: {ID: 3, Domain: "a.example.com"}}}
	h := acmeHandler(st, nil)

	if err := h.DeleteACMECertificate(ctx, 3); err != nil {
		t.Fatal(err)
	}
	if len(st.ACMECerts) != 0 {
		t.Error("row not deleted")
	}
	if logs := st.ACMELogs(); len(logs) != 1 || logs[0].Action != "delete" || logs[0].Domain != "a.example.com" {
		t.Errorf("logs = %+v", logs)
	}

	if err := h.DeleteACMECertificate(ctx, 3); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("second delete err = %v", err)
	}
	h.SetStore(missingACMEStore{&storefake.FakeStore{}})
	if err := h.DeleteACMECertificate(ctx, 3); err != nil {
		t.Errorf("deleting a missing id must be a no-op success, got %v", err)
	}

	st2 := &storefake.FakeStore{ACMECerts: map[int]*models.ACMECertificate{3: {ID: 3}}}
	st2.FailOn("DeleteACMECert", errors.New("fk"))
	if err := acmeHandler(st2, nil).DeleteACMECertificate(ctx, 3); err == nil {
		t.Error("delete error must surface")
	}
}

func TestUpdateACMECertificateAutoRenew(t *testing.T) {
	ctx := context.Background()
	st := &storefake.FakeStore{ACMECerts: map[int]*models.ACMECertificate{3: {ID: 3, Domain: "a.example.com"}}}
	h := acmeHandler(st, nil)

	got, err := h.UpdateACMECertificateAutoRenew(ctx, 3, true)
	if err != nil || got == nil || !got.AutoRenew || !st.ACMECerts[3].AutoRenew {
		t.Fatalf("toggle on = %+v, %v", got, err)
	}
	got, err = h.UpdateACMECertificateAutoRenew(ctx, 3, false)
	if err != nil || got.AutoRenew {
		t.Fatalf("toggle off = %+v, %v", got, err)
	}
	if _, err := h.UpdateACMECertificateAutoRenew(ctx, 9, true); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("unknown id err = %v", err)
	}
	st.FailOn("UpdateACMECertAutoRenew", errors.New("write failed"))
	if _, err := h.UpdateACMECertificateAutoRenew(ctx, 3, true); err == nil {
		t.Error("update error must surface")
	}
	h.SetStore(missingACMEStore{&storefake.FakeStore{}})
	if got, err := h.UpdateACMECertificateAutoRenew(ctx, 3, true); got != nil || err != nil {
		t.Errorf("missing row = %+v, %v", got, err)
	}
}

func TestACMEFiles_ServeStoredContentWithSafeNames(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	if err := os.WriteFile(certPath, []byte("CERT"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := &storefake.FakeStore{ACMECerts: map[int]*models.ACMECertificate{
		1: {ID: 1, Domain: "app.example.com", CertPath: certPath, KeyPath: keyPath},
		2: {ID: 2, Domain: "../../etc/passwd", CertPath: certPath, KeyPath: keyPath},
		3: {ID: 3, Domain: "pending.example.com"},
		4: {ID: 4, Domain: "gone.example.com", CertPath: filepath.Join(dir, "missing"), KeyPath: filepath.Join(dir, "missing")},
	}}
	h := acmeHandler(st, nil)

	fn, data, err := h.ACMECertificateFile(ctx, 1)
	if err != nil || fn != "app.example.com.crt" || string(data) != "CERT" {
		t.Errorf("cert = %q %q %v", fn, data, err)
	}
	fn, data, err = h.ACMEKeyFile(ctx, 1)
	if err != nil || fn != "app.example.com.key" || string(data) != "KEY" {
		t.Errorf("key = %q %q %v", fn, data, err)
	}

	// A hostile stored domain must not reach the Content-Disposition filename.
	fn, _, _ = h.ACMECertificateFile(ctx, 2)
	if fn != "certificate.crt" || strings.Contains(fn, "..") {
		t.Errorf("unsafe domain filename = %q", fn)
	}
	fn, _, _ = h.ACMEKeyFile(ctx, 2)
	if fn != "private.key" {
		t.Errorf("unsafe domain key filename = %q", fn)
	}

	if fn, data, err := h.ACMECertificateFile(ctx, 3); fn != "" || data != nil || err != nil {
		t.Errorf("no cert path = %q %v %v", fn, data, err)
	}
	if fn, data, err := h.ACMEKeyFile(ctx, 3); fn != "" || data != nil || err != nil {
		t.Errorf("no key path = %q %v %v", fn, data, err)
	}
	if _, _, err := h.ACMECertificateFile(ctx, 4); err == nil {
		t.Error("unreadable cert file must error")
	}
	if _, _, err := h.ACMEKeyFile(ctx, 4); err == nil {
		t.Error("unreadable key file must error")
	}
	if _, _, err := h.ACMECertificateFile(ctx, 99); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("unknown id err = %v", err)
	}
	if _, _, err := h.ACMEKeyFile(ctx, 99); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("unknown id err = %v", err)
	}
}

func TestAuditACMEKeyDownload_WritesPrefixedAuditEntry(t *testing.T) {
	st := &storefake.FakeStore{}
	h := acmeHandler(st, nil)
	h.AuditACMEKeyDownload(nil, 1, "a.example.com")
	if len(st.AuthLogs()) != 0 {
		t.Error("nil request must be ignored")
	}

	// Without a session user the audit line is intentionally dropped.
	r := httptest.NewRequestWithContext(context.Background(), "GET", "/", nil)
	h.AuditACMEKeyDownload(r, 1, "a.example.com")
	if len(st.AuthLogs()) != 0 {
		t.Errorf("anonymous request logged: %+v", st.AuthLogs())
	}

	st.Users = map[int]*models.User{7: {ID: 7, Username: "alice", Role: "admin"}}
	r = sessionRequest(t, h, 7, "alice", "admin")
	h.AuditACMEKeyDownload(r, 1, "a.example.com")
	logs := st.AuthLogs()
	if len(logs) != 1 || logs[0].Username != "alice" || !logs[0].Success ||
		logs[0].Reason != auditPrefix+"le.key_download id=1 domain=a.example.com" {
		t.Errorf("audit = %+v", logs)
	}
}

func TestACMESettingsAPI_GetAndPatchRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := &storefake.FakeStore{ACMESettings: storedACMESettingsAPI()}
	h := acmeHandler(st, nil)

	row, err := h.ACMESettingsAPI(ctx)
	if err != nil || row.Email != "acme@example.com" || row.Provider != "cloudflare" || row.R53Region != "eu-west-1" {
		t.Fatalf("get = %+v, %v", row, err)
	}

	email := "new@example.com"
	row, err = h.UpdateACMESettingsAPI(ctx, &ACMESettingsPatch{Email: &email})
	if err != nil || row.Email != email {
		t.Fatalf("patch = %+v, %v", row, err)
	}
	// Account material omitted from the patch must survive the save.
	if st.ACMESettings.CFToken != "stored-cf-token" || st.ACMESettings.R53SecretKey != "stored-r53-secret" {
		t.Errorf("secrets zeroed by unrelated patch: %+v", st.ACMESettings)
	}

	st.FailOn("GetACMESettings", errors.New("db down"))
	if _, err := h.ACMESettingsAPI(ctx); err == nil {
		t.Error("get must surface store error")
	}
	if _, err := h.UpdateACMESettingsAPI(ctx, &ACMESettingsPatch{}); err == nil {
		t.Error("patch must surface store error")
	}
}

func TestUpdateACMESettingsAPI_Validation(t *testing.T) {
	ctx := context.Background()
	str := func(s string) *string { return &s }
	cases := []struct {
		name  string
		start *models.ACMESettings
		patch *ACMESettingsPatch
	}{
		{"unknown provider", &models.ACMESettings{}, &ACMESettingsPatch{Provider: str("godaddy")}},
		{"cloudflare needs token", &models.ACMESettings{}, &ACMESettingsPatch{Provider: str("cloudflare")}},
		{"route53 needs key id", &models.ACMESettings{R53SecretKey: "s"}, &ACMESettingsPatch{Provider: str("route53")}},
		{"route53 needs secret", &models.ACMESettings{R53KeyID: "k"}, &ACMESettingsPatch{Provider: str("route53")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := &storefake.FakeStore{ACMESettings: tc.start}
			var ve *ValidationError
			if _, err := acmeHandler(st, nil).UpdateACMESettingsAPI(ctx, tc.patch); !errors.As(err, &ve) {
				t.Errorf("err = %v, want ValidationError", err)
			}
			for _, c := range st.Calls() {
				if c == "SaveACMESettings" {
					t.Error("invalid settings must not be saved")
				}
			}
		})
	}

	t.Run("save error", func(t *testing.T) {
		st := &storefake.FakeStore{}
		st.FailOn("SaveACMESettings", errors.New("write failed"))
		if _, err := acmeHandler(st, nil).UpdateACMESettingsAPI(ctx, &ACMESettingsPatch{Email: str("a@b.c")}); err == nil {
			t.Error("want error")
		}
	})
}

func TestAuditACMESettingsSave(t *testing.T) {
	st := &storefake.FakeStore{}
	h := acmeHandler(st, nil)
	h.AuditACMESettingsSave("")
	if len(st.AuthLogs()) != 0 {
		t.Error("empty username must not log")
	}
	h.AuditACMESettingsSave("alice")
	logs := st.AuthLogs()
	if len(logs) != 1 || logs[0].Username != "alice" || logs[0].Reason != auditPrefix+"acme.settings.save (api)" {
		t.Errorf("audit = %+v", logs)
	}
}

func TestListACMEEvents_PagesAndFilters(t *testing.T) {
	st := &storefake.FakeStore{}
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		st.AddACMELog(ctx, "a.example.com", "issue", "m")
	}
	st.AddACMELog(ctx, "b.example.com", "renew", "other")
	h := acmeHandler(st, nil)

	rows, total, err := h.ListACMEEvents("a.example.com", 1, 2)
	if err != nil || total != 3 || len(rows) != 2 || rows[0].Domain != "a.example.com" || rows[0].Action != "issue" {
		t.Errorf("filtered page = %+v total=%d err=%v", rows, total, err)
	}
	rows, total, _ = h.ListACMEEvents("", 1, 10)
	if total != 4 || len(rows) != 4 || rows[0].Domain != "b.example.com" {
		t.Errorf("all = %+v total=%d", rows, total)
	}
	if rows[0].CreatedAt == "" {
		t.Error("CreatedAt must always be formatted")
	}

	st.FailOn("ListACMELogsPaged", errors.New("db down"))
	if _, _, err := h.ListACMEEvents("", 1, 10); err == nil {
		t.Error("store error must surface")
	}
}
