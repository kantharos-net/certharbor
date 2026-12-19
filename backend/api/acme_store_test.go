package api_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"certharbor/acme"
	"certharbor/models"
	"certharbor/stepca"
)

// gateIssuer blocks every Issue call until the test ends. The handlers issue
// in a background goroutine that mutates the stored row, and FakeStore hands
// out its row pointers, so letting it finish mid-test would race the
// response-building reads. started reports each call as it begins.
type gateIssuer struct {
	started chan string
	release chan struct{}
}

func newGateIssuer(t *testing.T) *gateIssuer {
	t.Helper()
	g := &gateIssuer{started: make(chan string, 8), release: make(chan struct{})}
	t.Cleanup(func() { close(g.release) })
	return g
}

func (g *gateIssuer) Issue(_ context.Context, cfg *acme.ACMEConfig) (*acme.ACMEResult, error) {
	g.started <- cfg.Domain
	<-g.release
	return nil, errors.New("gate released")
}

func seedACME(t *testing.T, s *storeServer, id int, domain string) *models.ACMECertificate {
	t.Helper()
	certPEM, keyPEM := pemPair(t, domain, int64(2000+id))
	dir := filepath.Join(s.Dir, "acme-"+domain)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	cp, kp := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	if err := os.WriteFile(cp, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kp, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(60 * 24 * time.Hour)
	c := &models.ACMECertificate{ID: id, Domain: domain, Email: "a@" + domain, Provider: "http01", Status: "active", AutoRenew: true, CertPath: cp, KeyPath: kp, ExpiresAt: &exp}
	if s.Store.ACMECerts == nil {
		s.Store.ACMECerts = map[int]*models.ACMECertificate{}
	}
	s.Store.ACMECerts[id] = c
	return c
}

func TestACME_ListPaginatesAndStoreError(t *testing.T) {
	s := newStoreServer(t)
	seedACME(t, s, 1, "a.example.com")
	seedACME(t, s, 2, "b.example.com")
	c := s.clientFor(t, "manager")

	resp := s.send(t, c, http.MethodGet, "/api/v1/acme/certificates?pageSize=1&page=2") //nolint:bodyclose // closed via t.Cleanup inside doRequest
	wantStatus(t, resp, http.StatusOK)
	body := decodeJSON(t, resp)
	items, _ := body["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["domain"] != "b.example.com" {
		t.Fatalf("page 2 = %v, want b.example.com", items)
	}
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/acme/certificates?page=200&pageSize=200"), http.StatusUnprocessableEntity) //nolint:bodyclose // closed via t.Cleanup inside doRequest

	s.Store.FailOn("GetACMECerts", errors.New("boom"))
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/acme/certificates"), http.StatusInternalServerError) //nolint:bodyclose // closed via t.Cleanup inside doRequest
}

func TestACME_OptionsReflectSettings(t *testing.T) {
	s := newStoreServer(t)
	s.Cfg.AllowedDomainSuffixes = []string{"example.com"}
	s.Store.ACMESettings = &models.ACMESettings{Email: "ops@example.com", Provider: "cloudflare", CFToken: "tok", R53KeyID: "AKIA"}
	c := s.clientFor(t, "manager")

	resp := s.send(t, c, http.MethodGet, "/api/v1/acme/options")
	wantStatus(t, resp, http.StatusOK)
	body := decodeJSON(t, resp)
	if body["defaultProvider"] != "cloudflare" || body["defaultEmail"] != "ops@example.com" ||
		body["cloudflareConfigured"] != true || body["route53Configured"] != true {
		t.Fatalf("options = %v", body)
	}

	s.Store.FailOn("GetACMESettings", errors.New("boom"))
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/acme/options"), http.StatusInternalServerError)
}

func TestACME_CreateReturns201AndIssuesInBackground(t *testing.T) {
	s := newStoreServer(t)
	issuer := newGateIssuer(t)
	s.H.SetIssuer(issuer)
	c := s.clientFor(t, "manager")

	resp := s.sendJSON(t, c, http.MethodPost, "/api/v1/acme/certificates", `{"domain":"new.example.com","email":"a@example.com","provider":"http01","autoRenew":true}`)
	wantStatus(t, resp, http.StatusCreated)
	body := decodeJSON(t, resp)
	if body["domain"] != "new.example.com" || body["autoRenew"] != true {
		t.Fatalf("create body = %v", body)
	}
	select {
	case got := <-issuer.started:
		if got != "new.example.com" {
			t.Fatalf("issuer asked for %q, want new.example.com", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("background issuance never started")
	}

	// Duplicate domain, allowed-suffix violation: validation errors.
	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/acme/certificates", `{"domain":"new.example.com","email":"a@example.com"}`), http.StatusUnprocessableEntity)
	s.Cfg.AllowedDomainSuffixes = []string{"corp.test"}
	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/acme/certificates", `{"domain":"x.example.com","email":"a@example.com"}`), http.StatusUnprocessableEntity)
}

func TestACME_RenewDeletePatch(t *testing.T) {
	s := newStoreServer(t)
	useRealMissingRowSemantics(s)
	s.H.SetIssuer(newGateIssuer(t))
	seedACME(t, s, 1, "a.example.com")
	c := s.clientFor(t, "manager")

	resp := s.send(t, c, http.MethodPost, "/api/v1/acme/certificates/1/renew")
	wantStatus(t, resp, http.StatusOK)
	if body := decodeJSON(t, resp); body["domain"] != "a.example.com" {
		t.Fatalf("renew body = %v", body)
	}
	if r := s.send(t, c, http.MethodPost, "/api/v1/acme/certificates/99/renew"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("renew missing = %d, want 404", r.StatusCode)
	}

	resp = s.sendJSON(t, c, http.MethodPatch, "/api/v1/acme/certificates/1", `{"autoRenew":false}`)
	wantStatus(t, resp, http.StatusOK)
	if body := decodeJSON(t, resp); body["autoRenew"] != false {
		t.Fatalf("patch body = %v, want autoRenew false", body)
	}
	// An empty patch is a plain read.
	resp = s.sendJSON(t, c, http.MethodPatch, "/api/v1/acme/certificates/1", `{}`)
	wantStatus(t, resp, http.StatusOK)
	if r := s.sendJSON(t, c, http.MethodPatch, "/api/v1/acme/certificates/99", `{}`); r.StatusCode != http.StatusNotFound {
		t.Fatalf("empty patch of missing = %d, want 404", r.StatusCode)
	}
	if r := s.sendJSON(t, c, http.MethodPatch, "/api/v1/acme/certificates/99", `{"autoRenew":true}`); r.StatusCode != http.StatusNotFound {
		t.Fatalf("patch of missing = %d, want 404", r.StatusCode)
	}
	s.Store.FailOn("UpdateACMECertAutoRenew", errors.New("boom"))
	wantStatus(t, s.sendJSON(t, c, http.MethodPatch, "/api/v1/acme/certificates/1", `{"autoRenew":true}`), http.StatusInternalServerError)
	s.Store.FailOn("GetACMECert", errors.New("boom"))
	wantStatus(t, s.sendJSON(t, c, http.MethodPatch, "/api/v1/acme/certificates/1", `{}`), http.StatusInternalServerError)
	wantStatus(t, s.send(t, c, http.MethodDelete, "/api/v1/acme/certificates/1"), http.StatusInternalServerError)
	s.Store.FailOn("GetACMECert", nil)

	wantStatus(t, s.send(t, c, http.MethodDelete, "/api/v1/acme/certificates/1"), http.StatusNoContent)
	if len(s.Store.ACMECerts) != 0 {
		t.Fatalf("certificate still stored after delete: %v", s.Store.ACMECerts)
	}
}

func TestACME_DownloadCertAndKey(t *testing.T) {
	s := newStoreServer(t)
	useRealMissingRowSemantics(s)
	cert := seedACME(t, s, 1, "a.example.com")
	c := s.clientFor(t, "manager")

	resp := s.send(t, c, http.MethodGet, "/api/v1/acme/certificates/1/certificate")
	wantStatus(t, resp, http.StatusOK)
	if got := resp.Header.Get("Content-Disposition"); got != "attachment; filename=a.example.com.crt" {
		t.Fatalf("Content-Disposition = %q", got)
	}
	if !strings.Contains(string(readBody(t, resp)), "BEGIN CERTIFICATE") {
		t.Fatalf("body is not a PEM certificate")
	}

	resp = s.send(t, c, http.MethodGet, "/api/v1/acme/certificates/1/key")
	wantStatus(t, resp, http.StatusOK)
	if got := resp.Header.Get("Content-Disposition"); got != "attachment; filename=a.example.com.key" {
		t.Fatalf("Content-Disposition = %q", got)
	}
	if !strings.Contains(string(readBody(t, resp)), "PRIVATE KEY") {
		t.Fatalf("body is not a PEM key")
	}

	for _, p := range []string{"/api/v1/acme/certificates/99/certificate", "/api/v1/acme/certificates/99/key"} {
		if r := s.send(t, c, http.MethodGet, p); r.StatusCode != http.StatusNotFound {
			t.Fatalf("%s = %d, want 404", p, r.StatusCode)
		}
	}
	cert.KeyPath = ""
	if r := s.send(t, c, http.MethodGet, "/api/v1/acme/certificates/1/key"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("key without a path = %d, want 404", r.StatusCode)
	}
	cert.CertPath = filepath.Join(s.Dir, "gone.pem")
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/acme/certificates/1/certificate"), http.StatusInternalServerError)
}

func TestACMESettings_GetPatchRoundTrip(t *testing.T) {
	s := newStoreServer(t)
	s.Store.ACMESettings = &models.ACMESettings{Email: "old@example.com", Provider: "http01"}
	c := s.clientFor(t, "manager")

	resp := s.send(t, c, http.MethodGet, "/api/v1/acme/settings")
	wantStatus(t, resp, http.StatusOK)
	if body := decodeJSON(t, resp); body["email"] != "old@example.com" {
		t.Fatalf("settings = %v", body)
	}

	resp = s.sendJSON(t, c, http.MethodPatch, "/api/v1/acme/settings", `{"provider":"cloudflare","cfToken":"sekret","cfZoneId":"z1"}`)
	wantStatus(t, resp, http.StatusOK)
	raw := string(readBody(t, resp))
	if strings.Contains(raw, "sekret") || strings.Contains(strings.ToLower(raw), "cftoken") {
		t.Fatalf("response echoes the secret: %s", raw)
	}
	if got := s.Store.ACMESettings; got.CFToken != "sekret" || got.Provider != "cloudflare" || got.Email != "old@example.com" {
		t.Fatalf("stored settings = %+v, want merged patch", got)
	}
	audited := false
	for _, a := range s.Store.AuthLogs() {
		audited = audited || strings.Contains(a.Reason, "acme.settings.save")
	}
	if !audited {
		t.Fatalf("settings save wrote no audit entry")
	}

	// Validation: route53 without credentials.
	wantStatus(t, s.sendJSON(t, c, http.MethodPatch, "/api/v1/acme/settings", `{"provider":"route53","cfToken":""}`), http.StatusUnprocessableEntity)

	s.Store.FailOn("SaveACMESettings", errors.New("boom"))
	wantStatus(t, s.sendJSON(t, c, http.MethodPatch, "/api/v1/acme/settings", `{"email":"n@example.com"}`), http.StatusInternalServerError)
	s.Store.FailOn("GetACMESettings", errors.New("boom"))
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/acme/settings"), http.StatusInternalServerError)
}

func TestACMEEvents_FilterAndPaginate(t *testing.T) {
	s := newStoreServer(t)
	ctx := t.Context()
	s.Store.AddACMELog(ctx, "a.example.com", "issue", "started")
	s.Store.AddACMELog(ctx, "b.example.com", "issue", "started")
	s.Store.AddACMELog(ctx, "a.example.com", "renew", "done")
	c := s.clientFor(t, "manager")

	resp := s.send(t, c, http.MethodGet, "/api/v1/acme/events?domain=a.example.com")
	wantStatus(t, resp, http.StatusOK)
	body := decodeJSON(t, resp)
	items, _ := body["items"].([]any)
	if len(items) != 2 || items[0].(map[string]any)["action"] != "renew" {
		t.Fatalf("events for a.example.com = %v, want 2 newest first", items)
	}

	resp = s.send(t, c, http.MethodGet, "/api/v1/acme/events?pageSize=1&page=3")
	wantStatus(t, resp, http.StatusOK)
	if items, _ := decodeJSON(t, resp)["items"].([]any); len(items) != 1 {
		t.Fatalf("page 3 holds %d, want 1", len(items))
	}
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/acme/events?page=200&pageSize=200"), http.StatusUnprocessableEntity)

	s.Store.FailOn("ListACMELogsPaged", errors.New("boom"))
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/acme/events"), http.StatusInternalServerError)
}

func TestProvisioners_ListDegradesToEmpty(t *testing.T) {
	s := newStoreServer(t)
	c := s.clientFor(t, "viewer")
	s.CA.ProvisionersResult = []stepca.ProvisionerInfo{{Name: "acme", Type: "ACME"}, {Name: "jwk", Type: "JWK"}}

	resp := s.send(t, c, http.MethodGet, "/api/v1/provisioners")
	wantStatus(t, resp, http.StatusOK)
	got := string(readBody(t, resp))
	if !strings.Contains(got, `"name":"acme"`) || !strings.Contains(got, `"type":"JWK"`) {
		t.Fatalf("provisioners = %s", got)
	}

	s.CA.ProvisionersErr = errors.New("ca down")
	resp = s.send(t, c, http.MethodGet, "/api/v1/provisioners")
	wantStatus(t, resp, http.StatusOK)
	if got := strings.TrimSpace(string(readBody(t, resp))); got != "[]" {
		t.Fatalf("provisioners on CA error = %s, want []", got)
	}
}

func TestBackups_CreateListDownload(t *testing.T) {
	s := newStoreServer(t)
	adm := s.clientFor(t, "admin")

	resp := s.send(t, adm, http.MethodGet, "/api/v1/admin/backups")
	wantStatus(t, resp, http.StatusOK)
	if got := strings.TrimSpace(string(readBody(t, resp))); got != "[]" {
		t.Fatalf("empty backup list = %s, want []", got)
	}

	resp = s.send(t, adm, http.MethodPost, "/api/v1/admin/backups")
	wantStatus(t, resp, http.StatusCreated)
	created := decodeJSON(t, resp)
	id, _ := created["id"].(string)
	if id == "" || created["downloadUrl"] != "/api/v1/admin/backups/"+id+"/download" {
		t.Fatalf("create body = %v", created)
	}
	if _, err := os.Stat(filepath.Join(s.Dir, id+".tgz")); err != nil {
		t.Fatalf("backup file missing on disk: %v", err)
	}

	resp = s.send(t, adm, http.MethodGet, "/api/v1/admin/backups")
	wantStatus(t, resp, http.StatusOK)
	if got := string(readBody(t, resp)); !strings.Contains(got, id) {
		t.Fatalf("list %s does not include %s", got, id)
	}

	resp = s.send(t, adm, http.MethodGet, "/api/v1/admin/backups/"+id+"/download")
	wantStatus(t, resp, http.StatusOK)
	if resp.Header.Get("Content-Type") != "application/gzip" || !strings.Contains(resp.Header.Get("Content-Disposition"), id+".tgz") {
		t.Fatalf("download headers = %v", resp.Header)
	}
	want, _ := os.ReadFile(filepath.Join(s.Dir, id+".tgz")) //nolint:gosec // G304: test temp dir plus a server-minted id
	if got := readBody(t, resp); len(got) == 0 || !bytes.Equal(got, want) {
		t.Fatalf("downloaded bundle differs from the stored file")
	}

	audited := false
	for _, a := range s.Store.AuthLogs() {
		audited = audited || strings.Contains(a.Reason, "backup.create id="+id)
	}
	if !audited {
		t.Fatalf("backup creation wrote no audit entry")
	}
}

func TestBackups_DownloadNotFoundAndListError(t *testing.T) {
	s := newStoreServer(t)
	adm := s.clientFor(t, "admin")
	if r := s.send(t, adm, http.MethodGet, "/api/v1/admin/backups/nope/download"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("download of unknown id = %d, want 404", r.StatusCode)
	}
	// A backup directory that is a regular file cannot be listed.
	f := filepath.Join(s.Dir, "afile")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s.Cfg.BackupDir = f
	wantStatus(t, s.send(t, adm, http.MethodGet, "/api/v1/admin/backups"), http.StatusInternalServerError)
	wantStatus(t, s.send(t, adm, http.MethodPost, "/api/v1/admin/backups"), http.StatusInternalServerError)

	// A directory in place of the bundle file is found but unreadable.
	s.Cfg.BackupDir = s.Dir
	if err := os.Mkdir(filepath.Join(s.Dir, "isdir.tgz"), 0o750); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, s.send(t, adm, http.MethodGet, "/api/v1/admin/backups/isdir/download"), http.StatusInternalServerError)
}
