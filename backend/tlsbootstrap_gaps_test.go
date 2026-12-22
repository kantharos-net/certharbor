package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"certharbor/config"
	"certharbor/leafcert"
	"certharbor/stepca"

	"github.com/smallstep/certificates/api"
)

// rootFixture serves a step-ca style /root/ endpoint. status != 200 makes it
// fail, so the retry loop sees an error.
func rootFixture(t *testing.T, status int) (url, fingerprint string, rootPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/root/", func(w http.ResponseWriter, _ *http.Request) {
		if status != http.StatusOK {
			http.Error(w, "down", status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(api.RootResponse{RootPEM: api.NewCertificate(cert)})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(cert.Raw)
	return srv.URL, hex.EncodeToString(sum[:]), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// fileBlocker returns a regular file path, under which no directory can be made.
func fileBlocker(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestEnsureRootCert_FetchesAndWrites(t *testing.T) {
	fastBootstrap(t)
	url, fp, want := rootFixture(t, http.StatusOK)
	cfg := &config.Config{RootCert: filepath.Join(t.TempDir(), "sub", "root.crt"), CAURL: url, CAFingerprint: fp}
	if err := ensureRootCert(context.Background(), cfg); err != nil {
		t.Fatalf("ensureRootCert: %v", err)
	}
	got, err := os.ReadFile(cfg.RootCert) //nolint:gosec // G304: t.TempDir()-derived path
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Error("written root does not match the CA's root")
	}
}

func TestEnsureRootCert_ExhaustionIsNonFatal(t *testing.T) {
	fastBootstrap(t)
	url, fp, _ := rootFixture(t, http.StatusServiceUnavailable)
	cfg := &config.Config{RootCert: filepath.Join(t.TempDir(), "root.crt"), CAURL: url, CAFingerprint: fp}
	if err := ensureRootCert(context.Background(), cfg); err != nil {
		t.Fatalf("ensureRootCert must not fail on exhaustion: %v", err)
	}
	if _, err := os.Stat(cfg.RootCert); err == nil {
		t.Error("no root cert should be written when the CA never answers")
	}
}

func TestEnsureRootCert_ContextCancelledIsNonFatal(t *testing.T) {
	url, fp, _ := rootFixture(t, http.StatusServiceUnavailable)
	cfg := &config.Config{RootCert: filepath.Join(t.TempDir(), "root.crt"), CAURL: url, CAFingerprint: fp}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ensureRootCert(ctx, cfg); err != nil {
		t.Fatalf("ensureRootCert: %v", err)
	}
}

func TestEnsureRootCert_UnwritableDirErrors(t *testing.T) {
	fastBootstrap(t)
	url, fp, _ := rootFixture(t, http.StatusOK)
	cfg := &config.Config{RootCert: filepath.Join(fileBlocker(t), "root.crt"), CAURL: url, CAFingerprint: fp}
	if err := ensureRootCert(context.Background(), cfg); err == nil {
		t.Fatal("expected an error when the root cert directory cannot be created")
	}
}

func TestResolveUIHostname(t *testing.T) {
	if got := resolveUIHostname(&config.Config{UIHostname: "ui.example.com"}); got != "ui.example.com" {
		t.Errorf("configured hostname = %q", got)
	}
	want, err := os.Hostname()
	if err != nil || want == "" {
		want = "localhost"
	}
	if got := resolveUIHostname(&config.Config{}); got != want {
		t.Errorf("fallback hostname = %q, want %q", got, want)
	}
}

func TestWriteKeyPair(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "a", "c.crt"), filepath.Join(dir, "a", "c.key")
	if err := writeKeyPair(certPath, keyPath, []byte("cert"), []byte("key")); err != nil {
		t.Fatalf("writeKeyPair: %v", err)
	}
	for path, want := range map[string]string{certPath: "cert", keyPath: "key"} {
		got, err := os.ReadFile(path) //nolint:gosec // G304: t.TempDir()-derived path
		if err != nil || string(got) != want {
			t.Errorf("%s = %q, %v; want %q", path, got, err, want)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v, want 0600", path, info.Mode().Perm())
		}
	}
}

func TestWriteKeyPair_Errors(t *testing.T) {
	blocker := fileBlocker(t)
	dir := t.TempDir()
	if err := writeKeyPair(filepath.Join(blocker, "c.crt"), filepath.Join(blocker, "c.key"), nil, nil); err == nil {
		t.Error("expected error when the cert directory cannot be created")
	}
	if err := writeKeyPair(filepath.Join(dir, "c.crt"), filepath.Join(blocker, "c.key"), nil, nil); err == nil {
		t.Error("expected error when the key cannot be written")
	}
	if err := os.Mkdir(filepath.Join(dir, "occupied"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := writeKeyPair(filepath.Join(dir, "occupied"), filepath.Join(dir, "c.key"), nil, nil); err == nil {
		t.Error("expected error when the cert path is a directory")
	}
}

func TestLeafHasName(t *testing.T) {
	cert := &x509.Certificate{
		DNSNames:    []string{"Web.Example.com"},
		IPAddresses: []net.IP{net.ParseIP("10.0.0.5")},
	}
	tests := []struct {
		name string
		want bool
	}{
		{"web.example.com", true},
		{"WEB.EXAMPLE.COM", true},
		{"other.example.com", false},
		{"10.0.0.5", true},
		{"10.0.0.6", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := leafHasName(cert, tt.name); got != tt.want {
			t.Errorf("leafHasName(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestSelfSignFallback(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{SSLCert: filepath.Join(dir, "c.crt"), SSLKey: filepath.Join(dir, "c.key"), UIHostname: "ui.example.com", HostIP: "10.0.0.5"}
	if err := selfSignFallback(cfg); err != nil {
		t.Fatalf("selfSignFallback: %v", err)
	}
	if _, err := os.Stat(leafcert.FallbackMarker(cfg.SSLCert)); err != nil {
		t.Errorf("fallback marker missing: %v", err)
	}
	cert, err := leafcert.Read(cfg.SSLCert)
	if err != nil || !leafHasName(cert, "ui.example.com") {
		t.Errorf("fallback cert missing the UI hostname: %v", err)
	}
}

func TestSelfSignFallback_Errors(t *testing.T) {
	blocker := fileBlocker(t)
	if err := selfSignFallback(&config.Config{SSLCert: filepath.Join(blocker, "c.crt"), SSLKey: filepath.Join(blocker, "c.key")}); err == nil {
		t.Error("expected error when the pair cannot be written")
	}
	// The pair writes but the marker cannot: its path is a non-empty directory.
	dir := t.TempDir()
	cfg := &config.Config{SSLCert: filepath.Join(dir, "c.crt"), SSLKey: filepath.Join(dir, "c.key")}
	if err := os.MkdirAll(filepath.Join(leafcert.FallbackMarker(cfg.SSLCert), "x"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := selfSignFallback(cfg); err == nil {
		t.Error("expected error when the marker cannot be written")
	}
}

func TestNextRenewalSleep(t *testing.T) {
	dir := t.TempDir()
	tests := []struct {
		name     string
		validity time.Duration
		want     time.Duration
		tol      time.Duration
	}{
		// The helper backdates NotBefore by an hour, so total validity is validity+1h.
		{"two thirds of validity", 89 * time.Hour, 60 * time.Hour, time.Minute},
		{"clamped to the minimum", -59 * time.Minute, minRenewalSleep, 0},
		{"inverted window uses the failure backoff", -2 * time.Hour, uiCertRenewFailureBackoff, 0},
	}
	for _, tt := range tests {
		certPath := filepath.Join(dir, tt.name+".crt")
		if err := generateSelfSignedCertWithValidity(certPath, filepath.Join(dir, tt.name+".key"), "h", "", tt.validity); err != nil {
			t.Fatal(err)
		}
		got, err := nextRenewalSleep(certPath)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if d := got - tt.want; d < -tt.tol || d > tt.tol {
			t.Errorf("%s: sleep = %v, want %v +/- %v", tt.name, got, tt.want, tt.tol)
		}
	}
	if _, err := nextRenewalSleep(filepath.Join(dir, "missing.crt")); err == nil {
		t.Error("expected error for an unreadable certificate")
	}
}

func TestTLSRenewerTick_WithClientRenewsAndKeepsIt(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM := newFakeIssuedCert(t, 90*time.Hour)
	ca := &fakeCA{issueCertPEM: certPEM, issueKeyPEM: keyPEM}
	cfg := &config.Config{
		UITLSMode: "stepca", UIHostname: "fake.example.com", UICertDuration: time.Hour,
		SSLCert: filepath.Join(dir, "c.crt"), SSLKey: filepath.Join(dir, "c.key"),
	}
	client, sleep := tlsRenewerTick(context.Background(), cfg, ca, time.Now())
	if client != stepca.CA(ca) {
		t.Error("tick must carry the existing client forward")
	}
	if ca.issueCalls != 1 {
		t.Errorf("issue calls = %d, want 1", ca.issueCalls)
	}
	if sleep < minRenewalSleep {
		t.Errorf("sleep = %v, want at least %v", sleep, minRenewalSleep)
	}
}

func TestTLSRenewerTick_ClientStillMissing(t *testing.T) {
	cfg := &config.Config{CAURL: "https://127.0.0.1:1", RootCert: filepath.Join(t.TempDir(), "missing-root.crt")}
	client, sleep := tlsRenewerTick(context.Background(), cfg, nil, time.Now())
	if client != nil {
		t.Fatal("client must stay nil while construction fails")
	}
	if sleep != caRecoveryInterval {
		t.Errorf("sleep = %v, want %v while the client cannot be built", sleep, caRecoveryInterval)
	}
}

func TestTLSRenewerTick_BuildsClientFromRootFile(t *testing.T) {
	url, _, rootPEM := rootFixture(t, http.StatusOK)
	rootPath := filepath.Join(t.TempDir(), "root.crt")
	if err := os.WriteFile(rootPath, rootPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{CAURL: url, RootCert: rootPath}
	client, _ := tlsRenewerTick(context.Background(), cfg, nil, time.Now())
	if client == nil {
		t.Fatal("expected a CA client to be built from a valid root file")
	}
}
