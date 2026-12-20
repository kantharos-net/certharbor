package handlers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"certharbor/config"
	"certharbor/internal/clock"
	"certharbor/internal/testutil/storefake"
)

// testPKI is a root, an intermediate and a leaf written under dir, laid out
// the way the handlers expect (root_ca.crt and intermediate_ca.crt side by
// side, leaf under certs/<name>/).
type testPKI struct {
	dir      string
	rootPath string
	interPth string
	certPath string
	keyPath  string
	leaf     *x509.Certificate
	leafKey  *ecdsa.PrivateKey
	notAfter time.Time
	now      time.Time
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func sign(t *testing.T, tmpl, parent *x509.Certificate, pub, priv any) (*x509.Certificate, []byte) {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, der
}

// newTestPKI builds the chain. leafLife is how long the leaf is valid from
// 'now' (a fixed instant); the returned handler clock should be set to now.
func newTestPKI(t *testing.T, domain string, leafLife time.Duration) *testPKI {
	t.Helper()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"},
		NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	root, rootDER := sign(t, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	interKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	interTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Test Intermediate"},
		NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(5 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	inter, interDER := sign(t, interTmpl, root, &interKey.PublicKey, rootKey)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	notAfter := now.Add(leafLife)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1234567), Subject: pkix.Name{CommonName: domain},
		DNSNames: []string{domain, "alt." + domain}, IPAddresses: []net.IP{net.ParseIP("10.0.0.7")},
		NotBefore: now.Add(-time.Hour), NotAfter: notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	leaf, leafDER := sign(t, leafTmpl, inter, &leafKey.PublicKey, interKey)
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	p := &testPKI{
		dir: dir, rootPath: filepath.Join(dir, "root_ca.crt"), interPth: filepath.Join(dir, "intermediate_ca.crt"),
		certPath: filepath.Join(dir, "certs", "web", "certificate.crt"), keyPath: filepath.Join(dir, "certs", "web", "private.key"),
		leaf: leaf, leafKey: leafKey, notAfter: notAfter, now: now,
	}
	writePEM(t, p.rootPath, "CERTIFICATE", rootDER)
	writePEM(t, p.interPth, "CERTIFICATE", interDER)
	writePEM(t, p.certPath, "CERTIFICATE", leafDER)
	writePEM(t, p.keyPath, "PRIVATE KEY", keyDER)
	return p
}

func (p *testPKI) handler(fs *storefake.FakeStore) *Handler {
	h := newTestHandler(&config.Config{
		RootCert: p.rootPath, CertsDir: filepath.Join(p.dir, "certs"),
		AllowedDomainSuffixes: nil,
	}, testStore())
	h.SetStore(fs)
	h.SetClock(clock.NewFake(p.now))
	return h
}

func ecKeyPEM(t *testing.T, path string, key *ecdsa.PrivateKey, typ string) {
	t.Helper()
	var der []byte
	var err error
	if typ == "EC PRIVATE KEY" {
		der, err = x509.MarshalECPrivateKey(key)
	} else {
		der, err = x509.MarshalPKCS8PrivateKey(key)
	}
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, path, typ, der)
}

func bigOne() *big.Int { return big.NewInt(1) }
