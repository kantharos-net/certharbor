package handlers

import (
	"errors"
	"testing"
	"time"

	"certharbor/acme"
	"certharbor/config"
	"certharbor/internal/testutil"
	"certharbor/internal/testutil/storefake"
	"certharbor/models"
)

func renewalHandler(st *storefake.FakeStore, iss *testutil.FakeIssuer) *Handler {
	h := newMinimalHandler(&config.Config{ACMEDirectoryURL: "https://acme.test/dir"})
	h.SetStore(st)
	h.SetIssuer(iss)
	return h
}

// runRenewal is the one handler path that exercises both new seams at once:
// the due list comes from the fake store and issuance from the fake issuer.
func TestRunRenewal_SuccessRecordsPathsThroughFakes(t *testing.T) {
	issued := time.Now()
	expires := issued.Add(90 * 24 * time.Hour)
	st := &storefake.FakeStore{
		ACMECertsDue: []*models.ACMECertificate{{ID: 7, Domain: "app.example.com", Email: "ops@example.com", Provider: "http01"}},
		ACMESettings: &models.ACMESettings{CFToken: "tok"},
	}
	iss := &testutil.FakeIssuer{Result: &acme.ACMEResult{CertPath: "/c.pem", KeyPath: "/k.pem", IssuedAt: &issued, ExpiresAt: &expires}}

	renewalHandler(st, iss).runRenewal()

	calls := iss.Calls()
	if len(calls) != 1 || calls[0].Domain != "app.example.com" || calls[0].CFToken != "tok" ||
		calls[0].DirectoryURL != "https://acme.test/dir" {
		t.Fatalf("issuer calls = %+v", calls)
	}
	paths := st.PathUpdates()
	if len(paths) != 1 || paths[0].ID != 7 || paths[0].CertPath != "/c.pem" || paths[0].KeyPath != "/k.pem" {
		t.Fatalf("path updates = %+v", paths)
	}
	if len(st.StatusUpdates()) != 0 {
		t.Errorf("unexpected status updates on success: %+v", st.StatusUpdates())
	}
}

func TestRunRenewal_IssuerFailureMarksCertErrored(t *testing.T) {
	st := &storefake.FakeStore{
		ACMECertsDue: []*models.ACMECertificate{{ID: 3, Domain: "app.example.com"}},
	}
	iss := &testutil.FakeIssuer{Err: errors.New("rate limited")}

	renewalHandler(st, iss).runRenewal()

	su := st.StatusUpdates()
	if len(su) != 1 || su[0].ID != 3 || su[0].Status != "error" || su[0].LastErr != "rate limited" {
		t.Fatalf("status updates = %+v", su)
	}
	if len(st.PathUpdates()) != 0 {
		t.Error("paths must not be written when issuance fails")
	}
}

func TestRunRenewal_StoreErrorStopsBeforeIssuing(t *testing.T) {
	st := &storefake.FakeStore{DueErr: errors.New("db down")}
	iss := &testutil.FakeIssuer{}

	renewalHandler(st, iss).runRenewal()

	if n := len(iss.Calls()); n != 0 {
		t.Fatalf("issuer called %d times despite store error", n)
	}
}

func TestRunRenewal_OutOfPolicyCertIsSkipped(t *testing.T) {
	st := &storefake.FakeStore{
		ACMECertsDue: []*models.ACMECertificate{{ID: 1, Domain: "evil.other.org"}},
	}
	iss := &testutil.FakeIssuer{}
	h := renewalHandler(st, iss)
	h.cfg.AllowedDomainSuffixes = []string{".example.com"}

	h.runRenewal()

	if n := len(iss.Calls()); n != 0 {
		t.Fatalf("out-of-policy cert was issued (%d calls)", n)
	}
	logs := st.ACMELogs()
	if len(logs) != 1 || logs[0].Action != "error" {
		t.Fatalf("acme logs = %+v", logs)
	}
}
