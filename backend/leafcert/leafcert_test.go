package leafcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWriteAtomic_RenamesTmpSibling(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "web.crt")

	var calls [][2]string
	orig := rename
	rename = func(from, to string) error {
		calls = append(calls, [2]string{from, to})
		if _, err := os.Stat(to); err == nil {
			t.Errorf("%s already exists before rename: the write went in place", to)
		}
		return orig(from, to)
	}
	t.Cleanup(func() { rename = orig })

	if err := WriteAtomic(path, []byte("pem"), 0o600); err != nil {
		t.Fatalf("WriteAtomic: %v", err)
	}
	if len(calls) != 1 || calls[0][0] != path+".tmp" || calls[0][1] != path {
		t.Fatalf("rename calls = %v; want exactly [%s.tmp -> %s]", calls, path, path)
	}
	got, err := os.ReadFile(path) //nolint:gosec // G304: t.TempDir()-derived path
	if err != nil || string(got) != "pem" {
		t.Fatalf("content = %q, err = %v", got, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v; want 0600", info.Mode().Perm())
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Errorf(".tmp sibling left behind: %v", err)
	}
}

func TestWriteAtomic_RenameFailureLeavesTargetUntouched(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "web.key")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	orig := rename
	rename = func(string, string) error { return errors.New("boom") }
	t.Cleanup(func() { rename = orig })

	if err := WriteAtomic(path, []byte("new"), 0o600); err == nil {
		t.Fatal("expected an error")
	}
	got, _ := os.ReadFile(path) //nolint:gosec // G304: t.TempDir()-derived path
	if string(got) != "old" {
		t.Errorf("target = %q; want the old content untouched", got)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Errorf(".tmp sibling left behind after a failed rename: %v", err)
	}
}

func TestRenewalDueAndOverdue(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := &x509.Certificate{NotBefore: start, NotAfter: start.Add(3 * time.Hour)}
	if got := RenewalDue(c); !got.Equal(start.Add(2 * time.Hour)) {
		t.Fatalf("RenewalDue = %v; want two thirds in", got)
	}
	if Overdue(c, start.Add(2*time.Hour+RenewFailureBackoff)) {
		t.Error("exactly one backoff past the renewal point must not be overdue yet")
	}
	if !Overdue(c, start.Add(2*time.Hour+RenewFailureBackoff+time.Second)) {
		t.Error("more than one backoff past the renewal point must be overdue")
	}
}

func TestFallbackMarker(t *testing.T) {
	if got := FallbackMarker("/opt/certharbor/ssl/server.crt"); got != "/opt/certharbor/ssl/.fallback" {
		t.Errorf("FallbackMarker = %q", got)
	}
}

type fakeFile struct {
	writeErr, syncErr, closeErr error
	closed                      bool
}

func (f *fakeFile) Write(b []byte) (int, error) {
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return len(b), nil
}
func (f *fakeFile) Sync() error { return f.syncErr }
func (f *fakeFile) Close() error {
	f.closed = true
	return f.closeErr
}

func TestWriteAtomic_ErrorBranches(t *testing.T) {
	boom := errors.New("boom")
	cases := []struct {
		name    string
		file    *fakeFile
		openErr error
		chmod   error
		want    string
	}{
		{name: "open", openErr: boom, want: "creating"},
		{name: "write", file: &fakeFile{writeErr: boom}, want: "writing"},
		{name: "sync", file: &fakeFile{syncErr: boom}, want: "syncing"},
		{name: "close", file: &fakeFile{closeErr: boom}, want: "closing"},
		{name: "chmod", file: &fakeFile{}, chmod: boom, want: "chmod"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "web.crt")
			if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
			origOpen, origChmod := openFile, chmod
			t.Cleanup(func() { openFile, chmod = origOpen, origChmod })
			openFile = func(name string, _ int, _ os.FileMode) (tmpFile, error) {
				if tc.openErr != nil {
					return nil, tc.openErr
				}
				// A real stale tmp proves the error path removes it.
				if err := os.WriteFile(name, []byte("stale"), 0o600); err != nil {
					t.Fatal(err)
				}
				return tc.file, nil
			}
			chmod = func(string, os.FileMode) error { return tc.chmod }

			err := WriteAtomic(path, []byte("new"), 0o600)
			if !errors.Is(err, boom) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v; want wrapped boom containing %q", err, tc.want)
			}
			if tc.file != nil && !tc.file.closed {
				t.Error("file was not closed")
			}
			if got, _ := os.ReadFile(path); string(got) != "old" { //nolint:gosec // G304: t.TempDir()-derived path
				t.Errorf("target = %q; want untouched", got)
			}
			if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
				t.Errorf(".tmp left behind: %v", err)
			}
		})
	}
}

func TestRead(t *testing.T) {
	dir := t.TempDir()

	if _, err := Read(filepath.Join(dir, "missing.crt")); !os.IsNotExist(err) {
		t.Errorf("missing file: err = %v; want not-exist", err)
	}

	junk := filepath.Join(dir, "junk.crt")
	if err := os.WriteFile(junk, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(junk); err == nil || !strings.Contains(err.Error(), "no PEM block") {
		t.Errorf("non-PEM: err = %v; want no PEM block", err)
	}

	badDER := filepath.Join(dir, "bad.crt")
	badPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("garbage")})
	if err := os.WriteFile(badDER, badPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(badDER); err == nil {
		t.Error("bad DER: expected a parse error")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "leaf.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(dir, "good.crt")
	if err := WriteAtomic(good, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Read(good)
	if err != nil {
		t.Fatalf("valid PEM: %v", err)
	}
	if c.Subject.CommonName != "leaf.test" {
		t.Errorf("CN = %q; want leaf.test", c.Subject.CommonName)
	}
}
