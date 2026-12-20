package delivery

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"certharbor/models"
)

func TestFileMaterialLoader_LoadsCertAndKey(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	if err := os.WriteFile(certPath, []byte("CERT"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := FileMaterialLoader{}.Load(context.Background(), &models.Certificate{CertPath: certPath, KeyPath: keyPath})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if string(m.CertPEM) != "CERT" || string(m.KeyPEM) != "KEY" || m.Fingerprint != fingerprintOf([]byte("CERT")) {
		t.Errorf("material = %+v", m)
	}
}

func TestFileMaterialLoader_NoKeyPathLeavesKeyEmpty(t *testing.T) {
	certPath := filepath.Join(t.TempDir(), "c.pem")
	if err := os.WriteFile(certPath, []byte("CERT"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := FileMaterialLoader{}.Load(context.Background(), &models.Certificate{CertPath: certPath})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.KeyPEM) != 0 {
		t.Errorf("KeyPEM = %q, want empty", m.KeyPEM)
	}
}

func TestFileMaterialLoader_MissingFiles(t *testing.T) {
	dir := t.TempDir()
	_, err := FileMaterialLoader{}.Load(context.Background(), &models.Certificate{CertPath: filepath.Join(dir, "nope.pem")})
	if err == nil || !strings.Contains(err.Error(), "reading cert file") {
		t.Errorf("cert err = %v", err)
	}
	certPath := filepath.Join(dir, "c.pem")
	if werr := os.WriteFile(certPath, []byte("CERT"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	_, err = FileMaterialLoader{}.Load(context.Background(), &models.Certificate{CertPath: certPath, KeyPath: filepath.Join(dir, "nokey.pem")})
	if err == nil || !strings.Contains(err.Error(), "reading key file") {
		t.Errorf("key err = %v", err)
	}
}
