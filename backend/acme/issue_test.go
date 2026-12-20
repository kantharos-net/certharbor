package acme

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	legoacme "github.com/go-acme/lego/v4/acme"
)

func issueCfg(dir, provider string) *ACMEConfig {
	return &ACMEConfig{
		Email:        "ops@example.com",
		Domain:       "app.example.com",
		Provider:     provider,
		CFToken:      "cf-token",
		DirectoryURL: dir,
	}
}

func TestIssueCert_SuccessWritesFilesAndParsesDates(t *testing.T) {
	fake, dirURL := newFakeACME(t)

	res, err := IssueCert(issueCfg(dirURL, "http01"))
	if err != nil {
		t.Fatalf("IssueCert: %v", err)
	}

	want := filepath.Join(storageDir, "app.example.com")
	if res.CertPath != filepath.Join(want, "certificate.crt") || res.KeyPath != filepath.Join(want, "private.key") {
		t.Errorf("unexpected paths: %q %q", res.CertPath, res.KeyPath)
	}
	certPEM, err := os.ReadFile(res.CertPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("certificate.crt is not PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "app.example.com" {
		t.Errorf("leaf DNSNames = %v", leaf.DNSNames)
	}
	if res.IssuedAt == nil || res.ExpiresAt == nil {
		t.Fatal("dates not parsed")
	}
	if !res.IssuedAt.Equal(leaf.NotBefore) || !res.ExpiresAt.Equal(leaf.NotAfter) {
		t.Errorf("dates %v/%v do not match leaf %v/%v", res.IssuedAt, res.ExpiresAt, leaf.NotBefore, leaf.NotAfter)
	}
	if d := time.Until(*res.ExpiresAt); d < 80*24*time.Hour {
		t.Errorf("expiry too close: %v", d)
	}
	st, err := os.Stat(res.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("private key mode = %v, want 0600", st.Mode().Perm())
	}
	if fake.count("/acct") != 1 {
		t.Errorf("newAccount hits = %d, want 1", fake.count("/acct"))
	}
}

func TestIssueCert_RegistrationSavedAndReused(t *testing.T) {
	fake, dirURL := newFakeACME(t)

	if _, err := IssueCert(issueCfg(dirURL, "http01")); err != nil {
		t.Fatalf("first issue: %v", err)
	}
	reg, err := loadRegistration(accountFilePath())
	if err != nil || reg == nil {
		t.Fatalf("registration not saved: %v", err)
	}
	if !strings.HasSuffix(reg.URI, "/acct/1") {
		t.Errorf("saved registration URI = %q", reg.URI)
	}

	if _, err := IssueCert(issueCfg(dirURL, "http01")); err != nil {
		t.Fatalf("second issue: %v", err)
	}
	if got := fake.count("/acct"); got != 1 {
		t.Errorf("newAccount hits after reuse = %d, want 1", got)
	}
}

func TestIssueCert_CloudflareProviderIssues(t *testing.T) {
	_, dirURL := newFakeACME(t)
	if _, err := IssueCert(issueCfg(dirURL, "cloudflare")); err != nil {
		t.Fatalf("IssueCert cloudflare: %v", err)
	}
}

func TestIssueCert_CloudflareMissingToken(t *testing.T) {
	fake, dirURL := newFakeACME(t)
	cfg := issueCfg(dirURL, "cloudflare")
	cfg.CFToken = ""
	_, err := IssueCert(cfg)
	if err == nil || !strings.Contains(err.Error(), "Cloudflare API token") {
		t.Fatalf("err = %v, want missing token error", err)
	}
	if fake.count("/acct") != 0 {
		t.Error("registration must not happen before provider validation")
	}
}

func TestIssueCert_UnknownProvider(t *testing.T) {
	_, dirURL := newFakeACME(t)
	_, err := IssueCert(issueCfg(dirURL, "unknown-provider-xyz"))
	if err == nil || !strings.Contains(err.Error(), "unknown provider: unknown-provider-xyz") {
		t.Fatalf("err = %v, want unknown provider error", err)
	}
}

func TestIssueCert_InvalidDomain(t *testing.T) {
	useStorageDir(t, t.TempDir())
	cfg := issueCfg("https://127.0.0.1:1/dir", "http01")
	cfg.Domain = "../etc"
	if _, err := IssueCert(cfg); err == nil {
		t.Fatal("expected domain validation error")
	}
}

func TestIssueCert_DirectoryServerError(t *testing.T) {
	fake, dirURL := newFakeACME(t)
	fake.intercept = func(route string, _ int, w http.ResponseWriter, _ *http.Request) bool {
		if route == "/dir" {
			writeProblem(w, http.StatusInternalServerError, "urn:ietf:params:acme:error:serverInternal", "boom")
			return true
		}
		return false
	}
	_, err := IssueCert(issueCfg(dirURL, "http01"))
	if err == nil || !strings.Contains(err.Error(), "lego client") {
		t.Fatalf("err = %v, want lego client error", err)
	}
}

func TestIssueCert_RegistrationError(t *testing.T) {
	fake, dirURL := newFakeACME(t)
	fake.intercept = func(route string, _ int, w http.ResponseWriter, _ *http.Request) bool {
		if route == "/acct" {
			writeProblem(w, http.StatusForbidden, "urn:ietf:params:acme:error:unauthorized", "no")
			return true
		}
		return false
	}
	_, err := IssueCert(issueCfg(dirURL, "http01"))
	if err == nil || !strings.Contains(err.Error(), "registration") {
		t.Fatalf("err = %v, want registration error", err)
	}
	if _, statErr := os.Stat(accountFilePath()); statErr == nil {
		t.Error("registration file must not be written on failure")
	}
}

func TestIssueCert_RetriesAfterBadNonce(t *testing.T) {
	fake, dirURL := newFakeACME(t)
	fake.intercept = func(route string, n int, w http.ResponseWriter, _ *http.Request) bool {
		if route == "/neworder" && n == 1 {
			writeProblem(w, http.StatusBadRequest, legoacme.BadNonceErr, "stale nonce")
			return true
		}
		return false
	}
	if _, err := IssueCert(issueCfg(dirURL, "http01")); err != nil {
		t.Fatalf("IssueCert should recover from one badNonce: %v", err)
	}
	if got := fake.count("/neworder"); got != 2 {
		t.Errorf("newOrder hits = %d, want 2 (one rejected, one retried)", got)
	}
}

func TestIssueCert_RateLimitedIsTypedError(t *testing.T) {
	fake, dirURL := newFakeACME(t)
	fake.intercept = func(route string, _ int, w http.ResponseWriter, _ *http.Request) bool {
		if route == "/neworder" {
			w.Header().Set("Retry-After", "3600")
			writeProblem(w, http.StatusTooManyRequests, legoacme.RateLimitedErr, "too many certificates")
			return true
		}
		return false
	}
	_, err := IssueCert(issueCfg(dirURL, "http01"))
	var rl *legoacme.RateLimitedError
	if !errors.As(err, &rl) {
		t.Fatalf("err = %v, want *acme.RateLimitedError through the wrap", err)
	}
	if rl.RetryAfter != "3600" {
		t.Errorf("RetryAfter = %q", rl.RetryAfter)
	}
	if got := fake.count("/neworder"); got != 1 {
		t.Errorf("rate limit must not be retried, newOrder hits = %d", got)
	}
}

func TestIssueCert_FinalizeRejected(t *testing.T) {
	fake, dirURL := newFakeACME(t)
	fake.intercept = func(route string, _ int, w http.ResponseWriter, _ *http.Request) bool {
		if route == "/finalize" {
			writeProblem(w, http.StatusForbidden, "urn:ietf:params:acme:error:orderNotReady", "not ready")
			return true
		}
		return false
	}
	_, err := IssueCert(issueCfg(dirURL, "http01"))
	if err == nil || !strings.Contains(err.Error(), "certificate issuance") {
		t.Fatalf("err = %v, want certificate issuance error", err)
	}
}

// The failure tests below put a regular file or directory where IssueCert
// needs a directory or file. chmod based setups do nothing when the suite
// runs as root, which is the case in the CI container.

func TestIssueCert_CertDirNotCreatable(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	useStorageDir(t, blocker)
	_, err := IssueCert(issueCfg("https://127.0.0.1:1/dir", "http01"))
	if err == nil || !strings.Contains(err.Error(), "creating cert directory") {
		t.Fatalf("err = %v, want creating cert directory", err)
	}
}

func TestIssueCert_AccountKeyNotWritable(t *testing.T) {
	dir := t.TempDir()
	useStorageDir(t, dir)
	if err := os.MkdirAll(accountKeyPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := IssueCert(issueCfg("https://127.0.0.1:1/dir", "http01"))
	if err == nil || !strings.Contains(err.Error(), "account key") {
		t.Fatalf("err = %v, want account key error", err)
	}
}

func TestIssueCert_CertificateFileNotWritable(t *testing.T) {
	_, dirURL := newFakeACME(t)
	if err := os.MkdirAll(filepath.Join(storageDir, "app.example.com", "certificate.crt"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := IssueCert(issueCfg(dirURL, "http01")); err == nil {
		t.Fatal("expected error when certificate.crt cannot be written")
	}
}

func TestIssueCert_KeyFileNotWritable(t *testing.T) {
	_, dirURL := newFakeACME(t)
	if err := os.MkdirAll(filepath.Join(storageDir, "app.example.com", "private.key"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := IssueCert(issueCfg(dirURL, "http01")); err == nil {
		t.Fatal("expected error when private.key cannot be written")
	}
}

func TestLoadOrCreateKey_DirectoryNotCreatable(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := loadOrCreateKey(filepath.Join(blocker, "sub", "account.key"))
	if err == nil || !strings.Contains(err.Error(), "creating key directory") {
		t.Fatalf("err = %v, want creating key directory", err)
	}
}

func TestLoadOrCreateKey_CorruptDERIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "account.key")
	bad := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("garbage")})
	if err := os.WriteFile(path, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateKey(path); err == nil {
		t.Fatal("expected parse error for PEM block with bad DER")
	}
}

func TestDefaultIssuer_Issue(t *testing.T) {
	_, dirURL := newFakeACME(t)
	res, err := DefaultIssuer{}.Issue(t.Context(), issueCfg(dirURL, "http01"))
	if err != nil || res == nil {
		t.Fatalf("Issue: %v", err)
	}
}
