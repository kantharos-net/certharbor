package handlers

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"certharbor/internal/testutil/storefake"
	"certharbor/models"
	"certharbor/stepca"
)

func newFS() *storefake.FakeStore {
	return &storefake.FakeStore{Certs: map[int]*models.Certificate{}}
}

func checkStatus(checks []CertValidation, name string) string {
	for _, c := range checks {
		if c.Name == name {
			return c.Status
		}
	}
	return "missing"
}

func hasPrefixedAudit(fs *storefake.FakeStore) bool {
	for _, c := range fs.Calls() {
		if c == "LogAuth" {
			return true
		}
	}
	return false
}

// ─── certs.go / history.go / provisioners.go ─────────────────────────────────

func TestListCertificateSummaries_FiltersAndSearches(t *testing.T) {
	fs := newFS()
	fs.Certs[1] = &models.Certificate{ID: 1, Name: "Web", Domain: "a.example.com", Status: "active"}
	fs.Certs[2] = &models.Certificate{ID: 2, Name: "db", Domain: "b.example.com", Status: "revoked"}
	h := newTestHandler(testConfig(""), testStore())
	h.SetStore(fs)

	all, err := h.ListCertificateSummaries("", "")
	if err != nil || len(all) != 2 {
		t.Fatalf("all: %v %d", err, len(all))
	}
	active, _ := h.ListCertificateSummaries("active", "")
	if len(active) != 1 || active[0].Name != "Web" {
		t.Errorf("status filter: %+v", active)
	}
	byName, _ := h.ListCertificateSummaries("", "  WEB ")
	if len(byName) != 1 || byName[0].ID != 1 {
		t.Errorf("name search should be case-insensitive and trimmed: %+v", byName)
	}
	byDomain, _ := h.ListCertificateSummaries("", "b.example")
	if len(byDomain) != 1 || byDomain[0].ID != 2 {
		t.Errorf("domain search: %+v", byDomain)
	}
	none, _ := h.ListCertificateSummaries("", "zzz")
	if none == nil || len(none) != 0 {
		t.Errorf("no match must be an empty non-nil slice, got %#v", none)
	}
}

func TestListCertificateSummaries_StoreError(t *testing.T) {
	fs := newFS()
	boom := errors.New("boom")
	fs.FailOn("GetCerts", boom)
	h := newTestHandler(testConfig(""), testStore())
	h.SetStore(fs)
	if _, err := h.ListCertificateSummaries("", ""); !errors.Is(err, boom) {
		t.Errorf("want store error, got %v", err)
	}
}

func TestStatusSummary_CountsActiveAndExpiring(t *testing.T) {
	soon := time.Now().Add(5 * 24 * time.Hour)
	later := time.Now().Add(90 * 24 * time.Hour)
	fs := newFS()
	fs.Certs[1] = &models.Certificate{ID: 1, Name: "soon", Domain: "s.test", Status: "active", ExpiresAt: &soon}
	fs.Certs[2] = &models.Certificate{ID: 2, Name: "later", Domain: "l.test", Status: "active", ExpiresAt: &later}
	fs.Certs[3] = &models.Certificate{ID: 3, Name: "gone", Domain: "g.test", Status: "revoked", ExpiresAt: &soon}
	h := newTestHandler(testConfig(""), testStore())
	h.SetStore(fs)
	total, exp := h.StatusSummary()
	if total != 2 {
		t.Errorf("total = %d, want 2 active", total)
	}
	if len(exp) != 1 || exp[0].Name != "soon" || exp[0].Days > ExpiringSoonDays {
		t.Errorf("expiring = %+v", exp)
	}
}

func TestListHistory_ConvertsRowsAndPropagatesErrors(t *testing.T) {
	fs := newFS()
	_ = fs.InsertHistory("issue", "web", "a.test", "d1", "alice", "admin")
	_ = fs.InsertHistory("revoke", "web", "a.test", "d2", "bob", "manager")
	h := newTestHandler(testConfig(""), testStore())
	h.SetStore(fs)

	rows, total, err := h.ListHistory([]string{"revoke"}, "", 1, 10)
	if err != nil || total != 1 || len(rows) != 1 {
		t.Fatalf("rows=%v total=%d err=%v", rows, total, err)
	}
	if rows[0].Action != "revoke" || rows[0].Username != "bob" || rows[0].Role != "manager" || rows[0].Details != "d2" {
		t.Errorf("row not converted faithfully: %+v", rows[0])
	}
	fs.FailOn("GetHistory", errors.New("down"))
	if _, _, err := h.ListHistory(nil, "", 1, 10); err == nil {
		t.Error("store error must propagate")
	}
}

func TestListProvisioners(t *testing.T) {
	h := newTestHandler(testConfig(""), testStore())
	ca := &FakeCA{ProvisionersResult: []stepca.ProvisionerInfo{{Name: "admin", Type: "JWK"}, {Name: "acme", Type: "ACME"}}}
	h.SetCAClient(ca)
	got, err := h.ListProvisioners(context.Background())
	if err != nil || len(got) != 2 || got[0] != (CertProvisionerOption{Name: "admin", Type: "JWK"}) {
		t.Fatalf("got %+v err %v", got, err)
	}
	ca.ProvisionersErr = errors.New("ca down")
	got, err = h.ListProvisioners(context.Background())
	if err != nil || got == nil || len(got) != 0 {
		t.Errorf("CA failure must degrade to empty list, got %#v %v", got, err)
	}
}

func TestListProvisioners_NoCAClientDegrades(t *testing.T) {
	cfg := testConfig("")
	cfg.RootCert = filepath.Join(t.TempDir(), "missing.crt")
	h := newTestHandler(cfg, testStore())
	got, err := h.ListProvisioners(context.Background())
	if err != nil || got == nil || len(got) != 0 {
		t.Errorf("got %#v %v", got, err)
	}
}

func TestCertificateIssueOptions(t *testing.T) {
	cfg := testConfig("")
	cfg.AllowedDomainSuffixes = []string{"example.com"}
	h := newTestHandler(cfg, testStore())
	h.SetCAClient(&FakeCA{ProvisionersResult: []stepca.ProvisionerInfo{{Name: "admin", Type: "JWK"}}})
	o := h.CertificateIssueOptions(context.Background())
	if len(o.Templates) != 4 || o.Templates[0].ID != "server" || o.Templates[2].ID != "wildcard" {
		t.Errorf("templates: %+v", o.Templates)
	}
	if o.Templates[1].DefaultDuration != "87600h" {
		t.Errorf("internal default duration: %+v", o.Templates[1])
	}
	if len(o.KeyTypes) != 4 || len(o.Durations) != 4 || o.Durations[0].Label != "30 days" {
		t.Errorf("key types/durations: %+v %+v", o.KeyTypes, o.Durations)
	}
	if len(o.Provisioners) != 1 || o.Provisioners[0].Name != "admin" {
		t.Errorf("provisioners: %+v", o.Provisioners)
	}
	if o.DefaultTemplate != "server" || len(o.AllowedDomainSuffixes) != 1 {
		t.Errorf("defaults: %+v", o)
	}
	o.AllowedDomainSuffixes[0] = "mutated"
	if cfg.AllowedDomainSuffixes[0] != "example.com" {
		t.Error("options must hand out a copy of the configured suffixes")
	}
}

func TestCertificateIssueOptions_CAErrorLeavesProvisionersEmpty(t *testing.T) {
	h := newTestHandler(testConfig(""), testStore())
	h.SetCAClient(&FakeCA{ProvisionersErr: errors.New("x")})
	if o := h.CertificateIssueOptions(context.Background()); len(o.Provisioners) != 0 {
		t.Errorf("provisioners = %+v", o.Provisioners)
	}
}

// ─── audit.go ────────────────────────────────────────────────────────────────

func TestAuditSecurity_RecordsOnlyForAuthenticatedSession(t *testing.T) {
	store := testStore()
	fs := newFS()
	h := newTestHandler(testConfig(""), store)
	h.SetStore(fs)

	cookies := injectSession(t, store, map[interface{}]interface{}{"user_id": 7, "username": "alice", "role": "admin"})
	req := httptest.NewRequestWithContext(context.Background(), "POST", "/x", nil)
	req.RemoteAddr = "192.0.2.9:1234"
	for _, c := range cookies {
		req.AddCookie(c)
	}
	h.auditSecurity(req, "certificate.revoke id=1")
	h.auditSecurity(req, "")
	anon := httptest.NewRequestWithContext(context.Background(), "POST", "/x", nil)
	h.auditSecurity(anon, "should not log")

	var logs int
	for _, c := range fs.Calls() {
		if c == "LogAuth" {
			logs++
		}
	}
	if logs != 1 {
		t.Fatalf("LogAuth calls = %d, want 1 (anonymous and empty reason are no-ops)", logs)
	}
}

func TestAuditKeyDownload(t *testing.T) {
	fs := newFS()
	h := newTestHandler(testConfig(""), testStore())
	h.SetStore(fs)
	req := httptest.NewRequestWithContext(context.Background(), "GET", "/k", nil)
	h.AuditKeyDownload(nil, "alice", 3, "web", "a.test")
	h.AuditKeyDownload(req, "", 3, "web", "a.test")
	if hasPrefixedAudit(fs) {
		t.Fatal("nil request or empty username must not log")
	}
	h.AuditKeyDownload(req, "alice", 3, "web", "a.test")
	if !hasPrefixedAudit(fs) {
		t.Fatal("expected a LogAuth call")
	}
}

// ─── ca_api.go ───────────────────────────────────────────────────────────────

func TestFetchCAInfo(t *testing.T) {
	p := newTestPKI(t, "web.example.com", 24*time.Hour)
	h := p.handler(newFS())
	h.SetCAClient(&FakeCA{})
	info, err := h.FetchCAInfo(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !info.Reachable || !strings.Contains(info.Subject, "Test Root") {
		t.Errorf("info = %+v", info)
	}
	rootCert, _ := readPEMCert(p.rootPath)
	_, want := certFingerprints(rootCert)
	if info.FingerprintSHA256 != want || info.NotAfter != rootCert.NotAfter {
		t.Errorf("fingerprint/validity mismatch: %+v", info)
	}

	h.SetCAClient(&FakeCA{HealthErr: errors.New("down")})
	info, err = h.FetchCAInfo(context.Background())
	if err != nil || info.Reachable {
		t.Errorf("unhealthy CA must report Reachable=false, got %+v %v", info, err)
	}
}

func TestFetchCAInfo_BrokenRootIsAnError(t *testing.T) {
	p := newTestPKI(t, "web.example.com", time.Hour)
	if err := os.WriteFile(p.rootPath, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := p.handler(newFS())
	if _, err := h.FetchCAInfo(context.Background()); err == nil {
		t.Error("an unparsable root must be an error, not Reachable=false")
	}
}

func TestCABytesAndFullChain(t *testing.T) {
	p := newTestPKI(t, "web.example.com", time.Hour)
	h := p.handler(newFS())
	root, _ := os.ReadFile(p.rootPath)
	inter, _ := os.ReadFile(p.interPth)

	if got, err := h.RootCABytes(); err != nil || !bytes.Equal(got, root) {
		t.Errorf("RootCABytes: %v", err)
	}
	if got, err := h.IntermediateCABytes(); err != nil || !bytes.Equal(got, inter) {
		t.Errorf("IntermediateCABytes: %v", err)
	}
	chain, err := h.FullChainBytes()
	if err != nil || !bytes.Equal(chain, append(append([]byte{}, inter...), root...)) {
		t.Errorf("chain must be intermediate then root: %v", err)
	}

	// An intermediate without a trailing newline gets one inserted before the root.
	trimmed := bytes.TrimRight(inter, "\n")
	if err := os.WriteFile(p.interPth, trimmed, 0o600); err != nil { //nolint:gosec // G703: t.TempDir()-derived path
		t.Fatal(err)
	}
	chain, _ = h.FullChainBytes()
	if !bytes.Equal(chain, append(append(append([]byte{}, trimmed...), '\n'), root...)) {
		t.Error("missing newline between intermediate and root must be added")
	}
}

func TestCABytes_MissingFileIsNilNil(t *testing.T) {
	p := newTestPKI(t, "web.example.com", time.Hour)
	h := p.handler(newFS())
	_ = os.Remove(p.interPth)
	if b, err := h.IntermediateCABytes(); b != nil || err != nil {
		t.Errorf("missing file = (%v, %v), want (nil, nil)", b, err)
	}
	// Current behaviour: a missing intermediate or root is silently skipped,
	// so the chain degrades to whichever file exists (the api layer does not
	// distinguish this from a complete chain).
	root, _ := os.ReadFile(p.rootPath)
	if b, err := h.FullChainBytes(); err != nil || !bytes.Equal(b, root) {
		t.Errorf("chain with missing intermediate should be the root alone: %v", err)
	}
	p2 := newTestPKI(t, "web.example.com", time.Hour)
	h2 := p2.handler(newFS())
	inter2, _ := os.ReadFile(p2.interPth)
	_ = os.Remove(p2.rootPath)
	if b, err := h2.FullChainBytes(); err != nil || !bytes.Equal(b, inter2) {
		t.Errorf("chain with missing root should be the intermediate alone: %v", err)
	}
}

func TestCertificateFiles(t *testing.T) {
	p := newTestPKI(t, "web.example.com", time.Hour)
	fs := newFS()
	fs.Certs[1] = &models.Certificate{ID: 1, Name: "my-web", CertPath: p.certPath, KeyPath: p.keyPath}
	fs.Certs[2] = &models.Certificate{ID: 2, Name: "../bad", CertPath: p.certPath, KeyPath: p.keyPath}
	fs.Certs[3] = &models.Certificate{ID: 3, Name: "nopaths"}
	fs.Certs[4] = &models.Certificate{ID: 4, Name: "gone", CertPath: filepath.Join(p.dir, "nope"), KeyPath: filepath.Join(p.dir, "nope")}
	h := p.handler(fs)

	fn, data, err := h.CertificateCertFile(1)
	want, _ := os.ReadFile(p.certPath)
	if err != nil || fn != "my-web.crt" || !bytes.Equal(data, want) {
		t.Errorf("cert file = %q %v", fn, err)
	}
	fn, data, err = h.CertificateKeyFile(1)
	wantKey, _ := os.ReadFile(p.keyPath)
	if err != nil || fn != "my-web.key" || !bytes.Equal(data, wantKey) {
		t.Errorf("key file = %q %v", fn, err)
	}
	if fn, _, _ := h.CertificateCertFile(2); fn != "certificate.crt" {
		t.Errorf("unsafe name must fall back to generic filename, got %q", fn)
	}
	if fn, _, _ := h.CertificateKeyFile(2); fn != "private.key" {
		t.Errorf("unsafe name must fall back to generic filename, got %q", fn)
	}
	for _, id := range []int{3, 99} {
		fn, data, err := h.CertificateCertFile(id)
		if fn != "" || data != nil {
			t.Errorf("id %d cert: want empty, got %q %v", id, fn, err)
		}
		fn, data, _ = h.CertificateKeyFile(id)
		if fn != "" || data != nil {
			t.Errorf("id %d key: want empty", id)
		}
	}
	if _, _, err := h.CertificateCertFile(4); err == nil {
		t.Error("unreadable cert file must be an error")
	}
	if _, _, err := h.CertificateKeyFile(4); err == nil {
		t.Error("unreadable key file must be an error")
	}
}

func TestCertificateFiles_StoreError(t *testing.T) {
	fs := newFS()
	fs.FailOn("GetCert", errors.New("db"))
	h := newTestHandler(testConfig(""), testStore())
	h.SetStore(fs)
	if _, _, err := h.CertificateCertFile(1); err == nil {
		t.Error("cert: want error")
	}
	if _, _, err := h.CertificateKeyFile(1); err == nil {
		t.Error("key: want error")
	}
	if _, err := h.CertificateSummaryForAudit(1); err == nil {
		t.Error("audit summary: want error")
	}
}

func TestCertificateSummaryForAudit(t *testing.T) {
	fs := newFS()
	fs.Certs[1] = &models.Certificate{ID: 1, Name: "web", Domain: "a.test"}
	h := newTestHandler(testConfig(""), testStore())
	h.SetStore(fs)
	s, err := h.CertificateSummaryForAudit(1)
	if err != nil || s == nil || s.Name != "web" || s.Domain != "a.test" {
		t.Errorf("got %+v %v", s, err)
	}
	// FakeStore reports a missing row as sql.ErrNoRows; the handler passes it through.
	s, err = h.CertificateSummaryForAudit(9)
	if s != nil || !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("missing: %+v %v", s, err)
	}
}

// ─── cert_details.go ─────────────────────────────────────────────────────────

func TestFetchCertificateDetail_HealthyChain(t *testing.T) {
	p := newTestPKI(t, "web.example.com", 90*24*time.Hour)
	fs := newFS()
	fs.Certs[1] = &models.Certificate{ID: 1, Name: "web", Domain: "web.example.com", Status: "active", CertPath: p.certPath, KeyPath: p.keyPath}
	h := p.handler(fs)

	sum, detail, checks, err := h.FetchCertificateDetail(1)
	if err != nil || sum == nil || detail == nil {
		t.Fatalf("err=%v sum=%v detail=%v", err, sum, detail)
	}
	for _, name := range []string{"Certificate file", "Validity window", "Hostname/IP match", "Private key pair", "CA chain"} {
		if s := checkStatus(checks, name); s != "ok" {
			t.Errorf("%s = %s, want ok (%+v)", name, s, checks)
		}
	}
	_, fp256 := certFingerprints(p.leaf)
	if detail.Fingerprint256 != fp256 || detail.Serial != "1234567" || detail.SerialHex != "12D687" {
		t.Errorf("detail ids: %+v", detail)
	}
	if strings.Join(detail.DNSNames, ",") != "alt.web.example.com,web.example.com" {
		t.Errorf("DNS names must be sorted: %v", detail.DNSNames)
	}
	if len(detail.IPAddresses) != 1 || detail.IPAddresses[0] != "10.0.0.7" {
		t.Errorf("ips: %v", detail.IPAddresses)
	}
	if strings.Join(detail.KeyUsage, ",") != "Digital Signature,Key Encipherment" ||
		strings.Join(detail.ExtKeyUsage, ",") != "Server Auth,Client Auth" {
		t.Errorf("usage: %v %v", detail.KeyUsage, detail.ExtKeyUsage)
	}
	if detail.PublicKey != "ECDSA P-256" || !strings.Contains(detail.Signature, "ECDSA") {
		t.Errorf("key/sig labels: %q %q", detail.PublicKey, detail.Signature)
	}
}

func TestFetchCertificateDetail_NotFoundAndStoreError(t *testing.T) {
	fs := newFS()
	h := newTestHandler(testConfig(""), testStore())
	h.SetStore(fs)
	sum, detail, checks, err := h.FetchCertificateDetail(5)
	if sum != nil || detail != nil || checks != nil || !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("missing cert: %v %v %v %v", sum, detail, checks, err)
	}
	fs.FailOn("GetCert", errors.New("db down"))
	if _, _, _, err := h.FetchCertificateDetail(5); err == nil || err.Error() != "db down" {
		t.Errorf("err = %v", err)
	}
}

func TestBuildCertDetail_UnreadableCertFile(t *testing.T) {
	h := newTestHandler(testConfig(""), testStore())
	detail, checks := h.buildCertDetail(&models.Certificate{CertPath: filepath.Join(t.TempDir(), "none.crt")})
	if detail != nil || len(checks) != 1 || checks[0].Status != "err" {
		t.Errorf("detail=%v checks=%+v", detail, checks)
	}
}

func TestBuildCertDetail_ValidityWindowStates(t *testing.T) {
	cases := []struct {
		name   string
		life   time.Duration
		shift  time.Duration // moves the handler clock relative to the PKI "now"
		status string
	}{
		{"valid", 90 * 24 * time.Hour, 0, "ok"},
		{"expiring within 30 days", 10 * 24 * time.Hour, 0, "warn"},
		{"expired", 24 * time.Hour, 48 * time.Hour, "err"},
		{"not yet valid", 24 * time.Hour, -10 * time.Hour, "warn"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestPKI(t, "web.example.com", tc.life)
			fs := newFS()
			h := p.handler(fs)
			h.clock.(interface{ Set(time.Time) }).Set(p.now.Add(tc.shift))
			_, checks := h.buildCertDetail(&models.Certificate{Domain: "web.example.com", CertPath: p.certPath, KeyPath: p.keyPath})
			if got := checkStatus(checks, "Validity window"); got != tc.status {
				t.Errorf("status = %s, want %s", got, tc.status)
			}
		})
	}
}

func TestBuildCertDetail_PairAndNameFailures(t *testing.T) {
	p := newTestPKI(t, "web.example.com", 90*24*time.Hour)
	h := p.handler(newFS())

	_, checks := h.buildCertDetail(&models.Certificate{Domain: "other.test", CertPath: p.certPath, KeyPath: ""})
	if checkStatus(checks, "Hostname/IP match") != "warn" || checkStatus(checks, "Private key pair") != "warn" {
		t.Errorf("wrong domain + empty key path: %+v", checks)
	}

	_, checks = h.buildCertDetail(&models.Certificate{Domain: "10.0.0.7", CertPath: p.certPath, KeyPath: p.keyPath})
	if checkStatus(checks, "Hostname/IP match") != "ok" {
		t.Errorf("IP SAN should match: %+v", checks)
	}
	_, checks = h.buildCertDetail(&models.Certificate{Domain: "10.9.9.9", CertPath: p.certPath, KeyPath: p.keyPath})
	if checkStatus(checks, "Hostname/IP match") != "warn" {
		t.Errorf("foreign IP should warn: %+v", checks)
	}

	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherPath := filepath.Join(p.dir, "other.key")
	ecKeyPEM(t, otherPath, other, "PRIVATE KEY")
	_, checks = h.buildCertDetail(&models.Certificate{Domain: "web.example.com", CertPath: p.certPath, KeyPath: otherPath})
	if checkStatus(checks, "Private key pair") != "err" {
		t.Errorf("mismatched key must be err: %+v", checks)
	}

	// SEC1 "EC PRIVATE KEY" encoding of the real key is accepted too.
	secPath := filepath.Join(p.dir, "sec1.key")
	ecKeyPEM(t, secPath, p.leafKey, "EC PRIVATE KEY")
	_, checks = h.buildCertDetail(&models.Certificate{Domain: "web.example.com", CertPath: p.certPath, KeyPath: secPath})
	if checkStatus(checks, "Private key pair") != "ok" {
		t.Errorf("SEC1 key should pair: %+v", checks)
	}
}

func TestBuildCertDetail_CAChainFailsWithoutIntermediate(t *testing.T) {
	p := newTestPKI(t, "web.example.com", 90*24*time.Hour)
	h := p.handler(newFS())
	_ = os.Remove(p.interPth)
	_, checks := h.buildCertDetail(&models.Certificate{Domain: "web.example.com", CertPath: p.certPath, KeyPath: p.keyPath})
	if checkStatus(checks, "CA chain") != "err" {
		t.Errorf("chain must fail without intermediate: %+v", checks)
	}
	// A different root must not verify the leaf.
	p2 := newTestPKI(t, "web.example.com", 90*24*time.Hour)
	h.cfg.RootCert = p2.rootPath
	if err := os.WriteFile(p.interPth, mustRead(t, p2.interPth), 0o600); err != nil {
		t.Fatal(err)
	}
	_, checks = h.buildCertDetail(&models.Certificate{Domain: "web.example.com", CertPath: p.certPath, KeyPath: p.keyPath})
	if checkStatus(checks, "CA chain") != "err" {
		t.Errorf("leaf signed by another CA must fail verification: %+v", checks)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: test temp path
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestValidateKeyPair_BadKeyFiles(t *testing.T) {
	p := newTestPKI(t, "web.example.com", time.Hour)
	dir := t.TempDir()
	if err := validateKeyPair(p.leaf, filepath.Join(dir, "missing")); err == nil || !strings.Contains(err.Error(), "not readable") {
		t.Errorf("missing: %v", err)
	}
	notPEM := filepath.Join(dir, "plain")
	_ = os.WriteFile(notPEM, []byte("hello"), 0o600)
	if err := validateKeyPair(p.leaf, notPEM); err == nil || !strings.Contains(err.Error(), "PEM") {
		t.Errorf("non-PEM: %v", err)
	}
	junk := filepath.Join(dir, "junk")
	writePEM(t, junk, "PRIVATE KEY", []byte("not der"))
	if err := validateKeyPair(p.leaf, junk); err == nil || !strings.Contains(err.Error(), "not a supported") {
		t.Errorf("junk DER: %v", err)
	}
}

func TestParsePrivateKeyAndSigners(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	edPub, edKey, _ := ed25519.GenerateKey(rand.Reader)

	pkcs1 := x509.MarshalPKCS1PrivateKey(rsaKey)
	if s, err := parsePrivateKey(pkcs1); err != nil || !publicKeysEqual(rsaKey.Public(), s.Public()) {
		t.Errorf("pkcs1: %v", err)
	}
	pkcs8rsa, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	if s, err := parsePrivateKey(pkcs8rsa); err != nil || !publicKeysEqual(rsaKey.Public(), s.Public()) {
		t.Errorf("pkcs8 rsa: %v", err)
	}
	pkcs8ed, _ := x509.MarshalPKCS8PrivateKey(edKey)
	if s, err := parsePrivateKey(pkcs8ed); err != nil || !publicKeysEqual(edPub, s.Public()) {
		t.Errorf("pkcs8 ed25519: %v", err)
	}
	if _, err := parsePrivateKey([]byte("nope")); err == nil {
		t.Error("garbage must fail")
	}
	if _, err := signerFromKey("a string"); err == nil {
		t.Error("unsupported type must fail")
	}
	if s, err := signerFromKey(ecKey); err != nil || s == nil {
		t.Errorf("ecdsa: %v", err)
	}

	// publicKeysEqual: same type different value, different type, unknown type.
	ec2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if publicKeysEqual(ecKey.Public(), ec2.Public()) || publicKeysEqual(rsaKey.Public(), ecKey.Public()) {
		t.Error("distinct keys must not compare equal")
	}
	if !publicKeysEqual(ecKey.Public(), &ecKey.PublicKey) {
		t.Error("same ecdsa key must compare equal")
	}
	if publicKeysEqual(edPub, rsaKey.Public()) || publicKeysEqual("x", "x") {
		t.Error("mixed or unknown types must not compare equal")
	}
}

func TestPublicKeyLabel(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if got := publicKeyLabel(&x509.Certificate{PublicKey: &rsaKey.PublicKey}); got != "RSA 2048 bits" {
		t.Errorf("rsa = %q", got)
	}
	if got := publicKeyLabel(&x509.Certificate{PublicKey: edPub}); got != "Ed25519" {
		t.Errorf("ed = %q", got)
	}
	if got := publicKeyLabel(&x509.Certificate{PublicKey: 1, PublicKeyAlgorithm: x509.DSA}); got != "DSA" {
		t.Errorf("other = %q", got)
	}
}

func TestValidateNameMatch_EmptyAndDNS(t *testing.T) {
	p := newTestPKI(t, "web.example.com", time.Hour)
	if err := validateNameMatch(p.leaf, "  "); err == nil {
		t.Error("blank domain must fail")
	}
	if err := validateNameMatch(p.leaf, " web.example.com "); err != nil {
		t.Errorf("trimmed match: %v", err)
	}
	if err := validateNameMatch(p.leaf, "nope.example.com"); err == nil {
		t.Error("non-SAN name must fail")
	}
}

func TestLabelHelpers(t *testing.T) {
	if got := colonHex([]byte{0x0a, 0xff, 0x01}); got != "0A:FF:01" {
		t.Errorf("colonHex = %q", got)
	}
	if got := colonHex(nil); got != "" {
		t.Errorf("colonHex(nil) = %q", got)
	}
	all := keyUsageLabels(x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment |
		x509.KeyUsageDataEncipherment | x509.KeyUsageKeyAgreement | x509.KeyUsageCertSign | x509.KeyUsageCRLSign |
		x509.KeyUsageEncipherOnly | x509.KeyUsageDecipherOnly)
	if len(all) != 9 {
		t.Errorf("all usages = %v", all)
	}
	if got := keyUsageLabels(0); len(got) != 0 {
		t.Errorf("no usage = %v", got)
	}
	ext := extKeyUsageLabels([]x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning, x509.ExtKeyUsageOCSPSigning, x509.ExtKeyUsage(99)})
	if strings.Join(ext, "|") != "Code Signing|OCSP Signing|Unknown (99)" {
		t.Errorf("ext = %v", ext)
	}
	if got := ipStrings([]net.IP{net.ParseIP("::1"), net.ParseIP("10.1.2.3")}); strings.Join(got, ",") != "::1,10.1.2.3" {
		t.Errorf("ips = %v", got)
	}
	if got := ipStrings(nil); got == nil || len(got) != 0 {
		t.Errorf("nil ips must be empty non-nil: %#v", got)
	}
}

// ─── cert_ops.go: parsing helpers ────────────────────────────────────────────

func TestParseCertDatesAndKeyType(t *testing.T) {
	p := newTestPKI(t, "web.example.com", 24*time.Hour)
	issued, expires, serial, err := parseCertDates(p.certPath)
	if err != nil || serial != "1234567" || !expires.Equal(p.notAfter) || !issued.Equal(p.leaf.NotBefore) {
		t.Errorf("dates: %v %v %s %v", issued, expires, serial, err)
	}
	if kt := getCertKeyType(p.certPath); kt != "EC:P-256" {
		t.Errorf("key type = %q", kt)
	}

	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.crt")
	_ = os.WriteFile(plain, []byte("not pem"), 0o600)
	bad := filepath.Join(dir, "bad.crt")
	writePEM(t, bad, "CERTIFICATE", []byte("not der"))
	for _, path := range []string{filepath.Join(dir, "missing"), plain, bad} {
		if _, _, _, err := parseCertDates(path); err == nil {
			t.Errorf("parseCertDates(%s) must fail", path)
		}
		if kt := getCertKeyType(path); kt != "" {
			t.Errorf("getCertKeyType(%s) = %q, want empty", path, kt)
		}
	}
}

func TestGetCertKeyType_RSAAndEd25519(t *testing.T) {
	dir := t.TempDir()
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	edPub, edKey, _ := ed25519.GenerateKey(rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: bigOne(), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	for name, tc := range map[string]struct {
		pub, priv any
		want      string
	}{"rsa": {&rsaKey.PublicKey, rsaKey, "RSA:2048"}, "ed": {edPub, edKey, "Unknown"}} {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, tc.pub, tc.priv)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name+".crt")
		writePEM(t, path, "CERTIFICATE", der)
		if got := getCertKeyType(path); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

func TestScanExistingCerts_FindsOnlyUnregistered(t *testing.T) {
	p := newTestPKI(t, "web.example.com", time.Hour)
	certs := filepath.Join(p.dir, "certs")
	// A second, unregistered cert with no key, plus noise that must be ignored.
	second := newTestPKI(t, "api.example.com", time.Hour)
	writePEM(t, filepath.Join(certs, "api", "certificate.crt"), "CERTIFICATE", second.leaf.Raw)
	_ = os.WriteFile(filepath.Join(certs, "junk", "certificate.crt"), nil, 0o600)
	if err := os.MkdirAll(filepath.Join(certs, "broken"), 0o750); err == nil {
		_ = os.WriteFile(filepath.Join(certs, "broken", "certificate.crt"), []byte("x"), 0o600)
	}

	fs := newFS()
	h := p.handler(fs)
	got := h.ImportCandidates()
	byName := map[string]ImportCandidate{}
	for _, c := range got {
		byName[c.Name] = c
	}
	if len(byName) != 2 {
		t.Fatalf("candidates = %+v", got)
	}
	if byName["web"].KeyFile != p.keyPath || byName["api"].KeyFile != "" {
		t.Errorf("key discovery: %+v", byName)
	}

	fs.Certs[1] = &models.Certificate{ID: 1, Name: "web", Serial: "1234567"}
	got = h.ImportCandidates()
	for _, c := range got {
		if c.Name == "web" {
			t.Errorf("already registered serial must be skipped: %+v", got)
		}
	}
}

// ─── cert_ops.go: issue / renew / revoke ─────────────────────────────────────

// issuingCA returns a FakeCA that hands back the PKI's leaf and key PEM.
func issuingCA(t *testing.T, p *testPKI) *FakeCA {
	t.Helper()
	ca := &FakeCA{}
	ca.IssueResult.Cert = mustRead(t, p.certPath)
	ca.IssueResult.Key = mustRead(t, p.keyPath)
	return ca
}

func TestIssueCertificate_RoundTrip(t *testing.T) {
	p := newTestPKI(t, "web.example.com", 24*time.Hour)
	ca := issuingCA(t, p)
	// Start from an empty certs dir so the files on disk are the issued ones.
	_ = os.RemoveAll(filepath.Join(p.dir, "certs"))
	fs := newFS()
	h := p.handler(fs)
	h.SetCAClient(ca)

	sum, err := h.IssueCertificate(context.Background(), "alice", "admin", "  web ", " web.example.com ", "server", "720h", "RSA:2048")
	if err != nil || sum == nil {
		t.Fatalf("issue: %v", err)
	}
	if sum.Name != "web" || sum.Domain != "web.example.com" || sum.Serial != "1234567" || sum.KeyType != "RSA:2048" {
		t.Errorf("summary: %+v", sum)
	}
	row := fs.Certs[sum.ID]
	if row.IssueDuration != "720h" || row.CertPath != filepath.Join(p.dir, "certs", "web", "certificate.crt") {
		t.Errorf("stored row: %+v", row)
	}
	if !bytes.Equal(mustRead(t, row.CertPath), ca.IssueResult.Cert) {
		t.Error("certificate written to disk differs from what the CA returned")
	}
	if len(fs.History) != 1 || fs.History[0].Action != "issue" || fs.History[0].Username != "alice" || fs.History[0].Role != "admin" {
		t.Errorf("history: %+v", fs.History)
	}
	if !strings.Contains(fs.History[0].Details, "RSA:2048") || !strings.Contains(fs.History[0].Details, "720h") {
		t.Errorf("history details: %q", fs.History[0].Details)
	}
}

func TestIssueCertificate_ValidationFailures(t *testing.T) {
	p := newTestPKI(t, "web.example.com", time.Hour)
	fs := newFS()
	h := p.handler(fs)
	ca := &countingFakeCA{}
	h.SetCAClient(ca)
	ctx := context.Background()
	cases := []struct{ name, certName, domain, tmpl string }{
		{"missing name", "", "a.test", "server"},
		{"missing domain", "web", "  ", "server"},
		{"unknown template", "web", "a.test", "bogus"},
		{"wildcard without star", "web", "a.test", "wildcard"},
		{"unsafe cert name", "../etc", "a.test", "server"},
	}
	for _, tc := range cases {
		_, err := h.IssueCertificate(ctx, "u", "admin", tc.certName, tc.domain, tc.tmpl, "", "")
		var ve *ValidationError
		if !errors.As(err, &ve) {
			t.Errorf("%s: want ValidationError, got %v", tc.name, err)
		}
	}
	if ca.issueCalls != 0 || len(fs.Certs) != 0 {
		t.Errorf("validation failures must not reach the CA or store: calls=%d certs=%d", ca.issueCalls, len(fs.Certs))
	}
}

func TestIssueCertificate_CAAndStoreFailures(t *testing.T) {
	p := newTestPKI(t, "web.example.com", time.Hour)
	fs := newFS()
	h := p.handler(fs)
	ctx := context.Background()

	ca := &FakeCA{IssueErr: errors.New("ca refused")}
	h.SetCAClient(ca)
	if _, err := h.IssueCertificate(ctx, "u", "admin", "web2", "a.test", "server", "", ""); err == nil || !strings.Contains(err.Error(), "ca refused") {
		t.Errorf("CA error must surface: %v", err)
	}
	if len(fs.Certs) != 0 {
		t.Error("failed issuance must not store a row")
	}

	ca.IssueErr = nil
	ca.IssueResult.Cert = mustRead(t, p.certPath)
	ca.IssueResult.Key = mustRead(t, p.keyPath)
	fs.FailOn("InsertCert", errors.New("dup"))
	if _, err := h.IssueCertificate(ctx, "u", "admin", "web3", "a.test", "server", "", ""); err == nil || !strings.Contains(err.Error(), "database write") {
		t.Errorf("store error: %v", err)
	}
	if len(fs.History) != 0 {
		t.Error("no history row when the insert failed")
	}

	// Domain outside the operator policy is a validation error and never reaches the CA.
	fs.FailOn("InsertCert", nil)
	h.cfg.AllowedDomainSuffixes = []string{"corp.test"}
	if _, err := h.IssueCertificate(ctx, "u", "admin", "web4", "evil.com", "server", "", ""); err == nil {
		t.Error("domain outside policy must be rejected")
	}
}

func TestIssueCertificate_CAUnavailable(t *testing.T) {
	p := newTestPKI(t, "web.example.com", time.Hour)
	_ = os.Remove(p.rootPath) // stepca.New needs the root cert, so no client can be built
	h := p.handler(newFS())
	if _, err := h.IssueCertificate(context.Background(), "u", "admin", "web", "a.test", "server", "", ""); err == nil || !strings.Contains(err.Error(), "CA unreachable") {
		t.Errorf("err = %v", err)
	}
}

func TestRenewCertificate(t *testing.T) {
	p := newTestPKI(t, "web.example.com", 24*time.Hour)
	ca := issuingCA(t, p)
	fs := newFS()
	fs.Certs[1] = &models.Certificate{ID: 1, Name: "web", Domain: "web.example.com", CertPath: p.certPath, KeyPath: p.keyPath, Serial: "old", Status: "active"}
	h := p.handler(fs)
	h.SetCAClient(ca)
	ctx := context.Background()

	sum, err := h.RenewCertificate(ctx, "bob", "manager", 1)
	if err != nil || sum == nil {
		t.Fatalf("renew: %v", err)
	}
	if sum.KeyType != "EC:P-256" {
		t.Errorf("empty key type must default to EC:P-256, got %q", sum.KeyType)
	}
	var renewed *models.Certificate
	for _, c := range fs.Certs {
		if c.Serial == "1234567" {
			renewed = c
		}
	}
	if renewed == nil || renewed.IssueDuration != "8760h" {
		t.Errorf("renewed row must carry the parsed serial and fallback duration: %+v", renewed)
	}
	if len(fs.History) != 1 || fs.History[0].Action != "renew" || fs.History[0].Username != "bob" {
		t.Errorf("history: %+v", fs.History)
	}

	if s, err := h.RenewCertificate(ctx, "bob", "manager", 404); s != nil || !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("unknown id: %v %v", s, err)
	}
}

func TestRenewCertificate_Failures(t *testing.T) {
	p := newTestPKI(t, "web.example.com", 24*time.Hour)
	fs := newFS()
	fs.Certs[1] = &models.Certificate{ID: 1, Name: "web", Domain: "web.example.com", CertPath: p.certPath, KeyPath: p.keyPath, KeyType: "EC:P-384", IssueDuration: "720h"}
	fs.Certs[2] = &models.Certificate{ID: 2, Name: "esc", Domain: "web.example.com", CertPath: "/etc/passwd", KeyPath: "/etc/shadow"}
	h := p.handler(fs)
	ca := issuingCA(t, p)
	h.SetCAClient(ca)
	ctx := context.Background()

	ca.IssueErr = errors.New("ca down")
	if _, err := h.RenewCertificate(ctx, "u", "admin", 1); err == nil || !strings.Contains(err.Error(), "ca down") {
		t.Errorf("CA failure: %v", err)
	}
	ca.IssueErr = nil
	if _, err := h.RenewCertificate(ctx, "u", "admin", 2); err == nil {
		t.Error("a tampered path outside CertsDir must block renewal")
	}
	fs.FailOn("InsertCert", errors.New("db"))
	if _, err := h.RenewCertificate(ctx, "u", "admin", 1); err == nil || !strings.Contains(err.Error(), "database write") {
		t.Errorf("store failure: %v", err)
	}

	// No CA client at all: the same failure path, without panicking.
	h2 := p.handler(fs)
	_ = os.Remove(p.rootPath)
	fs.FailOn("InsertCert", nil)
	if _, err := h2.RenewCertificate(ctx, "u", "admin", 1); err == nil {
		t.Error("renewal without a CA client must fail")
	}
}

func TestRevokeCertificate(t *testing.T) {
	p := newTestPKI(t, "web.example.com", 24*time.Hour)
	fs := newFS()
	fs.Certs[1] = &models.Certificate{ID: 1, Name: "web", Domain: "web.example.com", CertPath: p.certPath, KeyPath: p.keyPath, Status: "active"}
	h := p.handler(fs)
	ca := &FakeCA{}
	h.SetCAClient(ca)
	ctx := context.Background()

	ca.RevokeErr = errors.New("crl unavailable")
	if _, err := h.RevokeCertificate(ctx, "u", "admin", 1); err == nil || !strings.Contains(err.Error(), "crl unavailable") {
		t.Errorf("CA failure: %v", err)
	}
	if fs.Certs[1].Status != "active" || len(fs.History) != 0 {
		t.Error("a failed revoke must leave the row active and unlogged")
	}

	ca.RevokeErr = nil
	sum, err := h.RevokeCertificate(ctx, "carol", "admin", 1)
	if err != nil || sum == nil || sum.Status != "revoked" {
		t.Fatalf("revoke: %+v %v", sum, err)
	}
	if len(fs.History) != 1 || fs.History[0].Action != "revoke" || fs.History[0].Username != "carol" {
		t.Errorf("history: %+v", fs.History)
	}

	fs.FailOn("UpdateCertStatus", errors.New("db"))
	fs.Certs[1].Status = "active"
	if _, err := h.RevokeCertificate(ctx, "u", "admin", 1); err == nil || !strings.Contains(err.Error(), "database write") {
		t.Errorf("store failure: %v", err)
	}
	if s, err := h.RevokeCertificate(ctx, "u", "admin", 77); s != nil || !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("unknown id: %v %v", s, err)
	}

	// No CA client available.
	_ = os.Remove(p.rootPath)
	h3 := p.handler(fs)
	fs.FailOn("UpdateCertStatus", nil)
	if _, err := h3.RevokeCertificate(ctx, "u", "admin", 1); err == nil {
		t.Error("revoke without a CA client must fail")
	}
}

// ─── cert_ops.go: imports ────────────────────────────────────────────────────

type memFile struct{ *bytes.Reader }

func (memFile) Close() error { return nil }
func (m memFile) ReadAt(b []byte, off int64) (int, error) {
	return m.Reader.ReadAt(b, off)
}

func TestImportCertificateUpload(t *testing.T) {
	p := newTestPKI(t, "web.example.com", 24*time.Hour)
	certPEM, keyPEM := mustRead(t, p.certPath), mustRead(t, p.keyPath)
	_ = os.RemoveAll(filepath.Join(p.dir, "certs"))
	fs := newFS()
	h := p.handler(fs)

	sum, err := h.ImportCertificateUpload("alice", "admin", " up ", "web.example.com", memFile{bytes.NewReader(certPEM)}, memFile{bytes.NewReader(keyPEM)})
	if err != nil || sum == nil {
		t.Fatalf("upload: %v", err)
	}
	row := fs.Certs[sum.ID]
	if row.Serial != "1234567" || row.KeyType != "EC:P-256" || !bytes.Equal(mustRead(t, row.KeyPath), keyPEM) {
		t.Errorf("row: %+v", row)
	}
	if len(fs.History) != 1 || fs.History[0].Action != "import" || !strings.Contains(fs.History[0].Details, "EC:P-256") {
		t.Errorf("history: %+v", fs.History)
	}

	sum, err = h.ImportCertificateUpload("alice", "admin", "nokey", "web.example.com", memFile{bytes.NewReader(certPEM)}, nil)
	if err != nil || fs.Certs[sum.ID].KeyPath != "" {
		t.Errorf("keyless upload must store an empty key path: %v %+v", err, fs.Certs[sum.ID])
	}
}

func TestImportCertificateUpload_Failures(t *testing.T) {
	p := newTestPKI(t, "web.example.com", 24*time.Hour)
	certPEM := mustRead(t, p.certPath)
	fs := newFS()
	h := p.handler(fs)
	good := func() memFile { return memFile{bytes.NewReader(certPEM)} }
	var ve *ValidationError

	if _, err := h.ImportCertificateUpload("u", "admin", "", "d", good(), nil); !errors.As(err, &ve) {
		t.Errorf("empty name: %v", err)
	}
	if _, err := h.ImportCertificateUpload("u", "admin", "n", "d", nil, nil); !errors.As(err, &ve) {
		t.Errorf("nil cert file: %v", err)
	}
	if _, err := h.ImportCertificateUpload("u", "admin", "a/b", "d", good(), nil); !errors.As(err, &ve) {
		t.Errorf("unsafe name: %v", err)
	}
	if _, err := h.ImportCertificateUpload("u", "admin", "garbage", "d", memFile{bytes.NewReader([]byte("nope"))}, nil); !errors.As(err, &ve) {
		t.Errorf("unparsable certificate must be a validation error: %v", err)
	}
	fs.FailOn("InsertCert", errors.New("dup"))
	if _, err := h.ImportCertificateUpload("u", "admin", "dupe", "d", good(), nil); !errors.As(err, &ve) || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("duplicate: %v", err)
	}
	if len(fs.History) != 0 {
		t.Error("no history for failed imports")
	}
}

func TestImportCertificateByPath(t *testing.T) {
	p := newTestPKI(t, "web.example.com", 24*time.Hour)
	fs := newFS()
	h := p.handler(fs)
	var ve *ValidationError

	sum, err := h.ImportCertificateByPath("alice", "admin", "bypath", "web.example.com", "web/certificate.crt", "web/private.key")
	if err != nil || sum == nil {
		t.Fatalf("import: %v", err)
	}
	row := fs.Certs[sum.ID]
	if row.CertPath != p.certPath || row.KeyPath != p.keyPath || row.Serial != "1234567" {
		t.Errorf("row: %+v", row)
	}
	if len(fs.History) != 1 || fs.History[0].Details != "Manual path" {
		t.Errorf("history: %+v", fs.History)
	}

	if _, err := h.ImportCertificateByPath("u", "admin", "", "d", "web/certificate.crt", ""); !errors.As(err, &ve) {
		t.Errorf("missing fields: %v", err)
	}
	if _, err := h.ImportCertificateByPath("u", "admin", "n", "d", "../../etc/passwd", ""); !errors.As(err, &ve) {
		t.Errorf("escaping cert path: %v", err)
	}
	if _, err := h.ImportCertificateByPath("u", "admin", "n", "d", "web/certificate.crt", "/etc/shadow"); !errors.As(err, &ve) {
		t.Errorf("absolute key path: %v", err)
	}
	if _, err := h.ImportCertificateByPath("u", "admin", "n", "d", "web/nothere.crt", ""); !errors.As(err, &ve) || !strings.Contains(err.Error(), "file not found") {
		t.Errorf("missing file: %v", err)
	}
	fs.FailOn("InsertCert", errors.New("dup"))
	if _, err := h.ImportCertificateByPath("u", "admin", "n2", "d", "web/certificate.crt", ""); !errors.As(err, &ve) || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("duplicate: %v", err)
	}
}

func TestSaveUploadedFile_CreateError(t *testing.T) {
	err := saveUploadedFile(memFile{bytes.NewReader([]byte("x"))}, filepath.Join(t.TempDir(), "no", "such", "dir", "f"))
	if err == nil {
		t.Error("creating a file in a missing directory must fail")
	}
}

// ─── pathsafe.go: remaining branches ─────────────────────────────────────────

func TestContainedAbsPath(t *testing.T) {
	root := t.TempDir()
	if got, err := containedAbsPath(root, filepath.Join(root, "a", "..", "b", "c.crt")); err != nil || got != filepath.Join(root, "b", "c.crt") {
		t.Errorf("inside: %q %v", got, err)
	}
	for _, bad := range []string{root, root + "-old/x", filepath.Join(root, "..", "x"), "/etc/passwd"} {
		if _, err := containedAbsPath(root, bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestContainedPath_RejectsAbsoluteAndParent(t *testing.T) {
	root := t.TempDir()
	for _, bad := range []string{"..", "../x", "/abs/path", "a/../../x"} {
		if _, err := containedPath(root, bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
	if got, err := containedPath(root, "a/./b"); err != nil || got != filepath.Join(root, "a", "b") {
		t.Errorf("clean relative: %q %v", got, err)
	}
	if _, err := containedPath(root, ""); err == nil {
		t.Error("empty candidate resolves to the root itself and must be rejected")
	}
}
