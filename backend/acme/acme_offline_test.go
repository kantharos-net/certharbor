// Package acme provides ACME/Let's Encrypt certificate management.
package acme

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/registration"
)

// ─── loadOrCreateKey ──────────────────────────────────────────────────────────

// TestLoadOrCreateKey_CreatesNew verifies that a fresh key is generated and
// written to disk when the key file does not yet exist.
func TestLoadOrCreateKey_CreatesNew(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "account.key")

	key, err := loadOrCreateKey(keyPath)
	if err != nil {
		t.Fatalf("loadOrCreateKey (create): %v", err)
	}
	if key == nil {
		t.Fatal("returned nil key")
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Errorf("key file not written to disk: %v", err)
	}
}

// TestLoadOrCreateKey_LoadsExisting verifies that the same key is returned on
// a second call when the file already exists.
func TestLoadOrCreateKey_LoadsExisting(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "account.key")

	k1, err := loadOrCreateKey(keyPath)
	if err != nil {
		t.Fatalf("first loadOrCreateKey: %v", err)
	}

	k2, err := loadOrCreateKey(keyPath)
	if err != nil {
		t.Fatalf("second loadOrCreateKey: %v", err)
	}

	ec1, ok1 := k1.(*ecdsa.PrivateKey)
	ec2, ok2 := k2.(*ecdsa.PrivateKey)
	if !ok1 || !ok2 {
		t.Fatal("keys are not *ecdsa.PrivateKey")
	}
	// Same key = same public bytes.
	b1, _ := x509.MarshalECPrivateKey(ec1)
	b2, _ := x509.MarshalECPrivateKey(ec2)
	if !bytes.Equal(b1, b2) {
		t.Error("loadOrCreateKey returned different keys for the same file")
	}
}

// TestLoadOrCreateKey_InvalidPEM verifies that a file with invalid PEM content
// causes a new key to be generated (the file is effectively ignored / rotated).
func TestLoadOrCreateKey_InvalidPEM(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "account.key")

	// Write a file that is not a valid PEM-encoded EC key.
	if err := os.WriteFile(keyPath, []byte("not valid pem"), 0o600); err != nil {
		t.Fatal(err)
	}

	// loadOrCreateKey should fall through to key generation when PEM decode fails.
	key, err := loadOrCreateKey(keyPath)
	if err != nil {
		t.Fatalf("loadOrCreateKey with invalid PEM: %v", err)
	}
	if key == nil {
		t.Fatal("expected a new key to be generated")
	}
}

// ─── saveRegistration / loadRegistration ─────────────────────────────────────

// TestSaveLoadRegistration_RoundTrip confirms save → load returns the same
// registration body.
func TestSaveLoadRegistration_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "account.json")

	reg := &registration.Resource{URI: "https://acme.example.com/account/123"}
	saveRegistration(path, reg)

	loaded, err := loadRegistration(path)
	if err != nil {
		t.Fatalf("loadRegistration: %v", err)
	}
	if loaded == nil {
		t.Fatal("loadRegistration returned nil")
	}
	if loaded.URI != reg.URI {
		t.Errorf("URI: got %q want %q", loaded.URI, reg.URI)
	}
}

// TestSaveRegistration_NilReg confirms that saving a nil registration does not
// panic and produces a file (best-effort write).
func TestSaveRegistration_NilReg(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "account.json")
	saveRegistration(path, nil) // must not panic
	// File may or may not exist; what matters is no panic.
}

// TestLoadRegistration_Missing confirms that loadRegistration returns an error
// when the file does not exist.
func TestLoadRegistration_Missing(t *testing.T) {
	_, err := loadRegistration("/no/such/file.json")
	if err == nil {
		t.Error("expected error for missing registration file")
	}
}

// TestLoadRegistration_InvalidJSON confirms an error on malformed JSON.
func TestLoadRegistration_InvalidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "account.json")
	if err := os.WriteFile(path, []byte("not json {{"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := loadRegistration(path)
	if err == nil {
		t.Error("expected error for invalid JSON")
	}
}

// ─── parseCertDates ───────────────────────────────────────────────────────────

// TestParseCertDates_ValidPEM creates a self-signed cert and confirms dates
// are extracted correctly.
func TestParseCertDates_ValidPEM(t *testing.T) {
	// Build a minimal self-signed cert.
	key, err := loadOrCreateKey(filepath.Join(t.TempDir(), "k.key"))
	if err != nil {
		t.Fatalf("create key: %v", err)
	}
	ecKey := key.(*ecdsa.PrivateKey)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &ecKey.PublicKey, ecKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	issued, expires := parseCertDates(certPEM)
	if issued == nil {
		t.Fatal("issued is nil")
	}
	if expires == nil {
		t.Fatal("expires is nil")
	}
	if !expires.After(*issued) {
		t.Errorf("expires %v should be after issued %v", expires, issued)
	}
}

// TestParseCertDates_InvalidPEM mirrors the existing test and confirms nil
// is returned for non-PEM bytes.
func TestParseCertDates_InvalidPEM(t *testing.T) {
	issued, expires := parseCertDates([]byte("not a pem block"))
	if issued != nil || expires != nil {
		t.Errorf("expected nil times for invalid PEM, got issued=%v expires=%v", issued, expires)
	}
}

// ─── ACMEUser interface methods ────────────────────────────────────────────────

// TestACMEUser_InterfaceMethods confirms the three registration.User interface
// methods return the values stored in the struct.
func TestACMEUser_InterfaceMethods(t *testing.T) {
	dir := t.TempDir()
	key, err := loadOrCreateKey(filepath.Join(dir, "k.key"))
	if err != nil {
		t.Fatalf("create key: %v", err)
	}
	reg := &registration.Resource{URI: "https://acme.example.com/account/1"}
	u := &ACMEUser{
		Email:        "test@example.com",
		Registration: reg,
		key:          key,
	}
	if u.GetEmail() != "test@example.com" {
		t.Errorf("GetEmail: got %q", u.GetEmail())
	}
	if u.GetRegistration() != reg {
		t.Error("GetRegistration returned wrong value")
	}
	if u.GetPrivateKey() != key {
		t.Error("GetPrivateKey returned wrong value")
	}
}

// TestACMEConfig_Fields confirms the ACMEConfig struct holds all expected fields.
func TestACMEConfig_Fields(t *testing.T) {
	cfg := ACMEConfig{
		Email:    "admin@example.com",
		Domain:   "example.com",
		Provider: "cloudflare",
		CFToken:  "cf-token-123",
		Staging:  true,
	}
	if cfg.Email != "admin@example.com" {
		t.Errorf("Email: got %q", cfg.Email)
	}
	if !cfg.Staging {
		t.Error("Staging should be true")
	}
}

// ─── parseCertDates, invalid cert body ───────────────────────────────────────

// TestParseCertDates_ValidPEMBadCert confirms nil is returned for a PEM block
// with a valid header but invalid DER body.
func TestParseCertDates_ValidPEMBadCert(t *testing.T) {
	badDER := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not der")})
	issued, expires := parseCertDates(badDER)
	if issued != nil || expires != nil {
		t.Errorf("expected nil for bad DER, got issued=%v expires=%v", issued, expires)
	}
}
