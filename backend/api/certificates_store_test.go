//nolint:bodyclose // every response is closed via t.Cleanup inside doRequest
package api_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"certharbor/models"
)

// pemPair returns a self-signed certificate and its PKCS8 key, both PEM.
func pemPair(t *testing.T, cn string, serial int64) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func readBody(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return b
}

func decodeJSON(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(readBody(t, resp), &m); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	return m
}

func wantStatus(t *testing.T, resp *http.Response, want int) {
	t.Helper()
	if resp.StatusCode != want {
		t.Fatalf("status = %d, want %d; body: %s", resp.StatusCode, want, readBody(t, resp))
	}
}

// seedCert writes cert and key files under the server's temp dir and stores a
// row pointing at them.
func seedCert(t *testing.T, s *storeServer, id int, name string) *models.Certificate {
	t.Helper()
	certPEM, keyPEM := pemPair(t, name+".example.com", int64(1000+id))
	dir := filepath.Join(s.Dir, name)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "certificate.crt"), filepath.Join(dir, "private.key")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(90 * 24 * time.Hour)
	c := &models.Certificate{
		ID: id, Name: name, Domain: name + ".example.com", Status: "active", KeyType: "EC:P-256",
		Serial: strconv.Itoa(1000 + id), CertPath: certPath, KeyPath: keyPath, ExpiresAt: &exp,
	}
	if s.Store.Certs == nil {
		s.Store.Certs = map[int]*models.Certificate{}
	}
	s.Store.Certs[id] = c
	return c
}

func TestCertificates_ListFiltersAndPaginates(t *testing.T) {
	s := newStoreServer(t)
	seedCert(t, s, 1, "alpha")
	seedCert(t, s, 2, "beta")
	seedCert(t, s, 3, "gamma")
	c := s.clientFor(t, "viewer")

	resp := s.send(t, c, http.MethodGet, "/api/v1/certificates?pageSize=2&page=2")
	wantStatus(t, resp, http.StatusOK)
	body := decodeJSON(t, resp)
	items, _ := body["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("page 2 of 3 items at pageSize 2 holds %d items, want 1", len(items))
	}
	if first, _ := items[0].(map[string]any); first["name"] != "gamma" {
		t.Fatalf("page 2 item = %v, want gamma", first["name"])
	}

	resp = s.send(t, c, http.MethodGet, "/api/v1/certificates?q=beta")
	wantStatus(t, resp, http.StatusOK)
	if items, _ := decodeJSON(t, resp)["items"].([]any); len(items) != 1 {
		t.Fatalf("q=beta returned %d items, want 1", len(items))
	}

	resp = s.send(t, c, http.MethodGet, "/api/v1/certificates?page=200&pageSize=200")
	wantStatus(t, resp, http.StatusUnprocessableEntity)
}

func TestCertificates_GetDetailAndNotFound(t *testing.T) {
	s := newStoreServer(t)
	useRealMissingRowSemantics(s)
	seedCert(t, s, 1, "alpha")
	c := s.clientFor(t, "viewer")

	resp := s.send(t, c, http.MethodGet, "/api/v1/certificates/1")
	wantStatus(t, resp, http.StatusOK)
	body := decodeJSON(t, resp)
	if body["name"] != "alpha" || body["subject"] == nil || body["fingerprintSha256"] == "" {
		t.Fatalf("detail body = %v, want name alpha and parsed x509 fields", body)
	}
	if v, _ := body["validations"].([]any); len(v) == 0 {
		t.Fatalf("validations empty, want at least the certificate-file check")
	}

	s.Store.Certs[1].CertPath = filepath.Join(s.Dir, "missing.crt")
	resp = s.send(t, c, http.MethodGet, "/api/v1/certificates/1")
	wantStatus(t, resp, http.StatusOK)
	if body := decodeJSON(t, resp); body["subject"] != nil {
		t.Fatalf("subject = %v for an unreadable file, want omitted", body["subject"])
	}

	resp = s.send(t, c, http.MethodGet, "/api/v1/certificates/99")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing certificate status = %d, want 404; body: %s", resp.StatusCode, readBody(t, resp))
	}
}

func TestCertificates_StoreErrorIsInternalError(t *testing.T) {
	s := newStoreServer(t)
	seedCert(t, s, 1, "alpha")
	c := s.clientFor(t, "viewer")
	s.Store.FailOn("GetCert", errors.New("boom"))
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/certificates/1"), http.StatusInternalServerError)
	s.Store.FailOn("GetCerts", errors.New("boom"))
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/certificates"), http.StatusInternalServerError)
}

func TestCertificates_OptionsAndImportCandidates(t *testing.T) {
	s := newStoreServer(t)
	s.Cfg.AllowedDomainSuffixes = []string{"example.com"}
	c := s.clientFor(t, "manager")

	resp := s.send(t, c, http.MethodGet, "/api/v1/certificates/options")
	wantStatus(t, resp, http.StatusOK)
	body := decodeJSON(t, resp)
	if tpl, _ := body["templates"].([]any); len(tpl) == 0 {
		t.Fatalf("templates empty: %v", body)
	}
	if sfx, _ := body["allowedDomainSuffixes"].([]any); len(sfx) != 1 {
		t.Fatalf("allowedDomainSuffixes = %v, want [example.com]", sfx)
	}

	// An on-disk pair no row references is an import candidate.
	certPEM, keyPEM := pemPair(t, "orphan.example.com", 77)
	dir := filepath.Join(s.Dir, "orphan")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "certificate.crt"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "private.key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	resp = s.send(t, c, http.MethodGet, "/api/v1/certificates/import-candidates")
	wantStatus(t, resp, http.StatusOK)
	var cands []map[string]any
	if err := json.Unmarshal(readBody(t, resp), &cands); err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 || cands[0]["name"] != "orphan" || cands[0]["keyFile"] == "" {
		t.Fatalf("candidates = %v, want the orphan pair", cands)
	}
}

func TestCertificates_IssueReturns201AndStoresRow(t *testing.T) {
	s := newStoreServer(t)
	s.CA.IssueResult.Cert, s.CA.IssueResult.Key = pemPair(t, "web.example.com", 5)
	c := s.clientFor(t, "manager")

	resp := s.sendJSON(t, c, http.MethodPost, "/api/v1/certificates", `{"name":"web","domain":"web.example.com"}`)
	wantStatus(t, resp, http.StatusCreated)
	body := decodeJSON(t, resp)
	if body["name"] != "web" {
		t.Fatalf("issued body = %v", body)
	}
	if len(s.Store.Certs) != 1 {
		t.Fatalf("stored %d certificates, want 1", len(s.Store.Certs))
	}
	if len(s.Store.History) == 0 || s.Store.History[0].Action != "issue" {
		t.Fatalf("history = %v, want an issue entry", s.Store.History)
	}

	// Invalid input maps to 422; a CA failure maps to 500.
	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/certificates", `{"name":"../x","domain":"web.example.com"}`), http.StatusUnprocessableEntity)
	s.CA.IssueErr = errors.New("ca down")
	wantStatus(t, s.sendJSON(t, c, http.MethodPost, "/api/v1/certificates", `{"name":"web2","domain":"web2.example.com"}`), http.StatusInternalServerError)
}

func uploadBody(t *testing.T, name, domain string, certPEM, keyPEM []byte) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("name", name)
	_ = mw.WriteField("domain", domain)
	fw, _ := mw.CreateFormFile("certFile", "c.crt")
	_, _ = fw.Write(certPEM)
	if keyPEM != nil {
		kw, _ := mw.CreateFormFile("keyFile", "k.key")
		_, _ = kw.Write(keyPEM)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf, mw.FormDataContentType()
}

func TestCertificates_ImportUploadReturns201(t *testing.T) {
	s := newStoreServer(t)
	c := s.clientFor(t, "manager")
	certPEM, keyPEM := pemPair(t, "up.example.com", 9)

	buf, ct := uploadBody(t, "up", "up.example.com", certPEM, keyPEM)
	resp := doRequest(t, c, http.MethodPost, s.URL+"/api/v1/certificates/import/upload", buf, func(r *http.Request) {
		r.Header.Set("Content-Type", ct)
		r.Header.Set("X-CSRF-Token", testCSRFToken)
	})
	wantStatus(t, resp, http.StatusCreated)
	if body := decodeJSON(t, resp); body["name"] != "up" {
		t.Fatalf("body = %v", body)
	}

	// Same name again collides in the store: validation error.
	buf, ct = uploadBody(t, "up", "up.example.com", certPEM, nil)
	s.Store.FailOn("InsertCert", errors.New("duplicate"))
	resp = doRequest(t, c, http.MethodPost, s.URL+"/api/v1/certificates/import/upload", buf, func(r *http.Request) {
		r.Header.Set("Content-Type", ct)
		r.Header.Set("X-CSRF-Token", testCSRFToken)
	})
	wantStatus(t, resp, http.StatusUnprocessableEntity)
}

func TestCertificates_ImportByPathsReportsPerItemResults(t *testing.T) {
	s := newStoreServer(t)
	c := s.clientFor(t, "manager")
	certPEM, keyPEM := pemPair(t, "p.example.com", 11)
	if err := os.WriteFile(filepath.Join(s.Dir, "p.crt"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir, "p.key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	payload := `[{"name":"p","domain":"p.example.com","certPath":"p.crt","keyPath":"p.key"},` +
		`{"name":"gone","domain":"g.example.com","certPath":"nope.crt"}]`
	resp := s.sendJSON(t, c, http.MethodPost, "/api/v1/certificates/import/paths", payload)
	wantStatus(t, resp, http.StatusOK)
	results, _ := decodeJSON(t, resp)["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("results = %v, want 2", results)
	}
	if r0, _ := results[0].(map[string]any); r0["status"] != "ok" {
		t.Fatalf("first result = %v, want ok", r0)
	}
	if r1, _ := results[1].(map[string]any); r1["status"] != "error" {
		t.Fatalf("second result = %v, want error", r1)
	}
}

func TestCertificates_RenewAndRevoke(t *testing.T) {
	s := newStoreServer(t)
	useRealMissingRowSemantics(s)
	cert := seedCert(t, s, 1, "alpha")
	s.CA.IssueResult.Cert, s.CA.IssueResult.Key = pemPair(t, cert.Domain, 1001)

	mgr := s.clientFor(t, "manager")
	resp := s.send(t, mgr, http.MethodPost, "/api/v1/certificates/1/renew")
	wantStatus(t, resp, http.StatusOK)
	if body := decodeJSON(t, resp); body["name"] != "alpha" {
		t.Fatalf("renew body = %v", body)
	}

	// Renew failure from the CA.
	s.CA.IssueErr = errors.New("ca down")
	wantStatus(t, s.send(t, mgr, http.MethodPost, "/api/v1/certificates/1/renew"), http.StatusInternalServerError)
	s.CA.IssueErr = nil

	// A missing certificate: the fake store reports sql.ErrNoRows.
	resp = s.send(t, mgr, http.MethodPost, "/api/v1/certificates/99/renew")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("renew of a missing certificate = %d, want 404", resp.StatusCode)
	}

	adm := s.clientFor(t, "admin")
	resp = s.send(t, adm, http.MethodPost, "/api/v1/certificates/1/revoke")
	wantStatus(t, resp, http.StatusOK)
	if body := decodeJSON(t, resp); body["status"] != "revoked" {
		t.Fatalf("revoke body = %v, want status revoked", body)
	}
	resp = s.send(t, adm, http.MethodPost, "/api/v1/certificates/99/revoke")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("revoke of a missing certificate = %d, want 404", resp.StatusCode)
	}
	s.CA.RevokeErr = errors.New("ca down")
	wantStatus(t, s.send(t, adm, http.MethodPost, "/api/v1/certificates/1/revoke"), http.StatusInternalServerError)
}

func TestCertificates_DownloadCertAndKey(t *testing.T) {
	s := newStoreServer(t)
	useRealMissingRowSemantics(s)
	cert := seedCert(t, s, 1, "alpha")
	c := s.clientFor(t, "manager")

	resp := s.send(t, c, http.MethodGet, "/api/v1/certificates/1/certificate")
	wantStatus(t, resp, http.StatusOK)
	if got := resp.Header.Get("Content-Disposition"); got != "attachment; filename=alpha.crt" {
		t.Fatalf("Content-Disposition = %q", got)
	}
	want, _ := os.ReadFile(cert.CertPath)
	if got := readBody(t, resp); !bytes.Equal(got, want) {
		t.Fatalf("downloaded certificate differs from the file on disk")
	}

	resp = s.send(t, c, http.MethodGet, "/api/v1/certificates/1/key")
	wantStatus(t, resp, http.StatusOK)
	if got := resp.Header.Get("Content-Disposition"); got != "attachment; filename=alpha.key" {
		t.Fatalf("Content-Disposition = %q", got)
	}
	if !strings.Contains(string(readBody(t, resp)), "PRIVATE KEY") {
		t.Fatalf("key download is not a PEM private key")
	}
	logged := false
	for _, a := range s.Store.AuthLogs() {
		logged = logged || strings.Contains(a.Reason, "key")
	}
	if !logged {
		t.Fatalf("key download wrote no audit entry: %v", s.Store.AuthLogs())
	}

	// A row without a key path, and a row that does not exist at all.
	s.Store.Certs[1].KeyPath = ""
	if r := s.send(t, c, http.MethodGet, "/api/v1/certificates/1/key"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("key of keyless cert = %d, want 404", r.StatusCode)
	}
	s.Store.Certs[1].CertPath = ""
	if r := s.send(t, c, http.MethodGet, "/api/v1/certificates/1/certificate"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("cert with no path = %d, want 404", r.StatusCode)
	}
	if r := s.send(t, c, http.MethodGet, "/api/v1/certificates/99/certificate"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("missing cert = %d, want 404", r.StatusCode)
	}
	s.Store.Certs[1].CertPath = filepath.Join(s.Dir, "gone.crt")
	wantStatus(t, s.send(t, c, http.MethodGet, "/api/v1/certificates/1/certificate"), http.StatusInternalServerError)
}

func TestCA_InfoAndFileDownloads(t *testing.T) {
	s := newStoreServer(t)
	rootPEM, _ := pemPair(t, "Root CA", 1)
	interPEM, _ := pemPair(t, "Intermediate CA", 2)
	s.Cfg.RootCert = filepath.Join(s.Dir, "root_ca.crt")
	adm := s.clientFor(t, "admin")
	mgr := s.clientFor(t, "manager")

	// Before any file exists every CA download is a 404.
	for _, p := range []string{"/api/v1/ca/root", "/api/v1/ca/intermediate", "/api/v1/ca/chain"} {
		if r := s.send(t, adm, http.MethodGet, p); r.StatusCode != http.StatusNotFound {
			t.Fatalf("%s without files = %d, want 404", p, r.StatusCode)
		}
	}
	wantStatus(t, s.send(t, mgr, http.MethodGet, "/api/v1/ca"), http.StatusInternalServerError)

	if err := os.WriteFile(s.Cfg.RootCert, rootPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir, "intermediate_ca.crt"), interPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	resp := s.send(t, mgr, http.MethodGet, "/api/v1/ca")
	wantStatus(t, resp, http.StatusOK)
	body := decodeJSON(t, resp)
	if body["reachable"] != true || !strings.Contains(body["subject"].(string), "Root CA") {
		t.Fatalf("CA info = %v", body)
	}
	s.CA.HealthErr = errors.New("down")
	if body := decodeJSON(t, s.send(t, mgr, http.MethodGet, "/api/v1/ca")); body["reachable"] != false {
		t.Fatalf("reachable = %v with an unhealthy CA, want false", body["reachable"])
	}

	cases := map[string]struct {
		file string
		want []byte
	}{
		"/api/v1/ca/root":         {"home-ca-root.crt", rootPEM},
		"/api/v1/ca/intermediate": {"home-ca-intermediate.crt", interPEM},
		"/api/v1/ca/chain":        {"home-ca-full-chain.crt", append(append([]byte{}, interPEM...), rootPEM...)},
	}
	for path, tc := range cases {
		resp := s.send(t, adm, http.MethodGet, path)
		wantStatus(t, resp, http.StatusOK)
		if got := resp.Header.Get("Content-Disposition"); !strings.HasSuffix(got, tc.file) {
			t.Fatalf("%s Content-Disposition = %q, want filename %s", path, got, tc.file)
		}
		if got := readBody(t, resp); !bytes.Equal(got, tc.want) {
			t.Fatalf("%s body differs from the file content", path)
		}
	}
}
