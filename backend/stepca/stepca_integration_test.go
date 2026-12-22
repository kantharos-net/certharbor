//go:build integration

package stepca

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"certharbor/config"
	"certharbor/internal/testutil/pgtest"
)

// Env contract with the CI integration job (and docs/testing.md): a real
// smallstep/step-ca container, its root certificate copied out, and the
// provisioner password in a file.
const (
	caURLEnv      = "STEPCA_URL"           // default https://localhost:9000
	caRootEnv     = "STEPCA_ROOT_CERT"     // path to root_ca.crt, required
	caProvEnv     = "STEPCA_PROVISIONER"   // default admin
	caPasswordEnv = "STEPCA_PASSWORD_FILE" // path to the provisioner password, required
)

func realCA(t *testing.T) (*Client, IssueRequest) {
	t.Helper()
	caURL := os.Getenv(caURLEnv)
	if caURL == "" {
		caURL = "https://localhost:9000"
	}
	root, password := os.Getenv(caRootEnv), os.Getenv(caPasswordEnv)
	if root == "" || password == "" {
		unavailable(t, "%s and %s must point at the step-ca root and password files", caRootEnv, caPasswordEnv)
	}
	u, err := url.Parse(caURL)
	if err != nil {
		t.Fatalf("%s=%q: %v", caURLEnv, caURL, err)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 2*time.Second)
	if err != nil {
		unavailable(t, "step-ca not reachable at %s: %v", u.Host, err)
	}
	_ = conn.Close()

	prov := os.Getenv(caProvEnv)
	if prov == "" {
		prov = "admin"
	}
	c, err := New(&config.Config{CAURL: caURL, RootCert: root, Provisioner: prov, PasswordFile: password})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c, IssueRequest{Domain: "svc.example.test", Duration: time.Hour, KeyType: "EC:P-256", Provisioner: prov, PasswordFile: password}
}

func unavailable(t *testing.T, format string, args ...any) {
	t.Helper()
	if pgtest.Required() {
		t.Fatalf("CERTHARBOR_INTEGRATION_REQUIRED=1 but "+format, args...)
	}
	t.Skipf("step-ca unavailable, skipping: "+format, args...)
}

func TestClient_IssuesCertificateSignedByRealCA(t *testing.T) {
	c, req := realCA(t)
	ctx := context.Background()
	if err := c.Health(ctx); err != nil {
		t.Fatalf("Health: %v", err)
	}

	certPEM, keyPEM, err := c.IssueCertificate(ctx, req)
	if err != nil {
		t.Fatalf("IssueCertificate: %v", err)
	}
	if len(keyPEM) == 0 {
		t.Fatal("no private key returned")
	}

	block, rest := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("certificate output is not PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != req.Domain {
		t.Errorf("SANs = %v, want [%s]", leaf.DNSNames, req.Domain)
	}
	if rem := time.Until(leaf.NotAfter); rem <= 0 || rem > req.Duration+time.Minute {
		t.Errorf("lifetime remaining %s, want within the requested %s", rem, req.Duration)
	}

	rootPEM, err := os.ReadFile(os.Getenv(caRootEnv))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(rootPEM)
	inter := x509.NewCertPool()
	if ib, _ := pem.Decode(rest); ib != nil {
		ic, err := x509.ParseCertificate(ib.Bytes)
		if err != nil {
			t.Fatalf("parse intermediate: %v", err)
		}
		inter.AddCert(ic)
	} else {
		t.Error("bundle has no intermediate after the leaf")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: req.Domain}); err != nil {
		t.Errorf("leaf does not chain to the CA root: %v", err)
	}
}

func TestClient_RevokesIssuedCertificate(t *testing.T) {
	c, req := realCA(t)
	ctx := context.Background()
	certPEM, keyPEM, err := c.IssueCertificate(ctx, req)
	if err != nil {
		t.Fatalf("IssueCertificate: %v", err)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "leaf.crt"), filepath.Join(dir, "leaf.key")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := c.Revoke(ctx, certPath, keyPath); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	// The CA records the serial as revoked, so a second request is refused.
	if err := c.Revoke(ctx, certPath, keyPath); err == nil {
		t.Error("second Revoke succeeded, want the CA to refuse an already revoked serial")
	}
}
