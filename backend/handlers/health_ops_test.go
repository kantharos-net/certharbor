package handlers

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"certharbor/config"
	"certharbor/internal/clock"
	"certharbor/internal/testutil"
	"certharbor/internal/testutil/storefake"
	"certharbor/leafcert"
)

func statusOf(checks []HealthCheck, name string) (HealthCheck, bool) {
	for _, c := range checks {
		if c.Name == name {
			return c, true
		}
	}
	return HealthCheck{}, false
}

func mustStatus(t *testing.T, checks []HealthCheck, name, want string) HealthCheck {
	t.Helper()
	c, ok := statusOf(checks, name)
	if !ok {
		t.Fatalf("check %q missing from %+v", name, checks)
	}
	if c.Status != want {
		t.Errorf("check %q = %s (%s), want %s", name, c.Status, c.Detail, want)
	}
	return c
}

func serveReady(t *testing.T, status int) (url, rootPEMPath string) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	p := filepath.Join(t.TempDir(), "root.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(p, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return srv.URL, p
}

func readyBody(t *testing.T, h *Handler) (int, map[string]string) {
	t.Helper()
	rr := httptest.NewRecorder()
	h.Readiness(rr, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/ready", nil))
	var body map[string]string
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q: %v", rr.Body.String(), err)
	}
	return rr.Code, body
}

func TestReadiness_AllComponentsHealthy(t *testing.T) {
	url, root := serveReady(t, 200)
	h := newMinimalHandler(&config.Config{CAURL: url, RootCert: root})
	h.SetStore(&storefake.FakeStore{})

	code, body := readyBody(t, h)
	if code != 200 || body["status"] != "ready" {
		t.Errorf("code=%d body=%v", code, body)
	}
}

func TestReadiness_ReportsEachFailingComponent(t *testing.T) {
	url, root := serveReady(t, 200)

	fs := &storefake.FakeStore{PingErr: errors.New("conn refused")}
	h := newMinimalHandler(&config.Config{CAURL: url, RootCert: root})
	h.SetStore(fs)
	code, body := readyBody(t, h)
	if code != 503 || body["db"] != "unreachable" || body["ca"] != "ok" || body["status"] != "not ready" {
		t.Errorf("db down: code=%d body=%v", code, body)
	}

	badURL, badRoot := serveReady(t, 500)
	h = newMinimalHandler(&config.Config{CAURL: badURL, RootCert: badRoot})
	h.SetStore(&storefake.FakeStore{})
	code, body = readyBody(t, h)
	if code != 503 || body["ca"] != "http-500" || body["db"] != "ok" {
		t.Errorf("ca 500: code=%d body=%v", code, body)
	}
}

func TestCheckCAReachability_Variants(t *testing.T) {
	ctx := context.Background()
	if got := newMinimalHandler(&config.Config{}).checkCAReachability(ctx); got != "unconfigured" {
		t.Errorf("empty url = %q", got)
	}
	if got := newMinimalHandler(&config.Config{CAURL: "http://bad\x7fhost"}).checkCAReachability(ctx); got != "bad-url" {
		t.Errorf("bad url = %q", got)
	}
	url, _ := serveReady(t, 200)
	// Trusting no custom root, the httptest certificate is unknown to the system pool.
	if got := newMinimalHandler(&config.Config{CAURL: url, RootCert: filepath.Join(t.TempDir(), "absent")}).checkCAReachability(ctx); got != "unreachable" {
		t.Errorf("untrusted ca = %q", got)
	}
}

func TestLeafReadiness_NilConfigAndPlainLeafAreReady(t *testing.T) {
	if !(&Handler{}).leafReadiness(map[string]string{}, time.Now()) {
		t.Error("nil config must not block readiness")
	}
	cfg := leafCfg(t)
	cfg.UITLSMode, cfg.WebTLSMode = "", ""
	body := map[string]string{}
	// Unmanaged leaves that do not exist yet are ignored rather than failing readiness.
	if !newMinimalHandler(cfg).leafReadiness(body, time.Now()) {
		t.Errorf("unmanaged missing leaf blocked readiness: %v", body)
	}
}

func TestLeafReadiness_ManagedFailureModes(t *testing.T) {
	now := time.Now()
	t.Run("missing managed leaf", func(t *testing.T) {
		body := map[string]string{}
		if newMinimalHandler(leafCfg(t)).leafReadiness(body, now) || !strings.HasPrefix(body["backendCert"], "missing ") {
			t.Errorf("body = %v", body)
		}
	})
	t.Run("fallback marker", func(t *testing.T) {
		cfg := leafCfg(t)
		writeLeaf(t, cfg.SSLCert, now.Add(-time.Minute), now.Add(time.Hour))
		writeLeaf(t, cfg.WebSSLCert, now.Add(-time.Minute), now.Add(time.Hour))
		marker := leafcert.FallbackMarker(cfg.SSLCert)
		if err := os.WriteFile(marker, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		body := map[string]string{}
		if newMinimalHandler(cfg).leafReadiness(body, now) || !strings.HasPrefix(body["backendCert"], "self-signed-fallback") {
			t.Errorf("body = %v", body)
		}
	})
	t.Run("overdue renewal", func(t *testing.T) {
		cfg := leafCfg(t)
		writeLeaf(t, cfg.SSLCert, now.Add(-100*24*time.Hour), now.Add(-time.Hour))
		writeLeaf(t, cfg.WebSSLCert, now.Add(-time.Minute), now.Add(24*time.Hour))
		body := map[string]string{}
		if newMinimalHandler(cfg).leafReadiness(body, now) || body["backendCert"] != "renewal-overdue" {
			t.Errorf("body = %v", body)
		}
	})
}

func TestSystemInfo_ReflectsConfigAndUptime(t *testing.T) {
	prev := StartedAt
	StartedAt = time.Now().Add(-90 * time.Minute)
	t.Cleanup(func() { StartedAt = prev })
	h := newMinimalHandler(&config.Config{CAURL: "https://ca", Provisioner: "prov", StepCAImage: "img:1", SessionSecure: true})

	si := h.SystemInfo()
	if si.CAURL != "https://ca" || si.Provisioner != "prov" || si.StepCAImage != "img:1" || !si.SessionSecure ||
		si.Version != Version || si.Uptime == "" {
		t.Errorf("info = %+v", si)
	}
}

// opsLayout lays out a valid step-ca tree under one temp dir:
// base/certs/{root_ca.crt,intermediate_ca.crt} and base/config/ca.json, the
// structure checkCAConfig and intermediateCertPath derive from RootCert.
type opsLayout struct {
	base string
	cfg  *config.Config
	pki  *testPKI
}

func newOpsLayout(t *testing.T, caJSON string) *opsLayout {
	t.Helper()
	pki := newTestPKI(t, "web.example.com", 24*time.Hour)
	base := t.TempDir()
	certs := filepath.Join(base, "certs")
	if err := os.MkdirAll(filepath.Join(base, "config"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(certs, 0o750); err != nil {
		t.Fatal(err)
	}
	copyTo := func(src, dst string) {
		b, err := os.ReadFile(src) //nolint:gosec // G304: test fixture path
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, b, 0o600); err != nil { //nolint:gosec // G703: test fixture path under t.TempDir
			t.Fatal(err)
		}
	}
	root := filepath.Join(certs, "root_ca.crt")
	copyTo(pki.rootPath, root)
	copyTo(pki.interPth, filepath.Join(certs, "intermediate_ca.crt"))
	copyTo(pki.certPath, filepath.Join(base, "ui.crt"))
	copyTo(pki.keyPath, filepath.Join(base, "ui.key"))
	pw := filepath.Join(base, "password")
	if err := os.WriteFile(pw, []byte("hunter2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if caJSON != "" {
		if err := os.WriteFile(filepath.Join(base, "config", "ca.json"), []byte(caJSON), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	uploads := filepath.Join(base, "uploads")
	if err := os.MkdirAll(uploads, 0o750); err != nil {
		t.Fatal(err)
	}
	return &opsLayout{base: base, pki: pki, cfg: &config.Config{
		RootCert: root, PasswordFile: pw, SSLCert: filepath.Join(base, "ui.crt"), SSLKey: filepath.Join(base, "ui.key"),
		CertsDir: certs, UploadDir: uploads, Provisioner: "admin", StepCAImage: "smallstep/step-ca:0.29.0", SessionSecure: true,
	}}
}

const goodCAJSON = `{"authority":{"provisioners":[{"name":"admin","type":"JWK","claims":{"defaultTLSCertDuration":"8760h","maxTLSCertDuration":"87600h"}}]}}`

func (l *opsLayout) handler(t *testing.T, fs *storefake.FakeStore, ca *testutil.FakeCA) *Handler {
	t.Helper()
	h := newMinimalHandler(l.cfg)
	h.SetStore(fs)
	h.SetCAClient(ca)
	h.SetClock(clock.NewFake(l.pki.now))
	return h
}

func TestPreflight_HealthyEnvironment(t *testing.T) {
	l := newOpsLayout(t, goodCAJSON)
	h := l.handler(t, &storefake.FakeStore{}, &testutil.FakeCA{})
	useFakeExec(t, &fakeExec{stdout: "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/x 9999999 1 5000000 1% /\n"})

	checks, sum := h.Preflight(context.Background())

	for _, name := range []string{
		"PostgreSQL", "Step-CA API", "Root CA certificate", "Intermediate CA certificate", "Provisioner password file",
		"UI TLS certificate", "UI TLS private key", "Issued certificates directory", "Upload directory", "Provisioner",
		"Default TLS duration", "Max TLS duration", "Root CA integrity", "Intermediate CA integrity", "Full chain",
		"step-ca image pin", "Disk space", "Session cookie",
	} {
		mustStatus(t, checks, name, "ok")
	}
	// No step-ca secret exists on the CI host, so the sync check can only warn.
	mustStatus(t, checks, "Provisioner password sync", "warn")
	if sum.Errors != 0 || sum.OK == 0 || sum.Warnings != 1 {
		t.Errorf("summary = %+v", sum)
	}
}

func TestPreflight_ReportsEachBrokenDependency(t *testing.T) {
	l := newOpsLayout(t, "")
	l.cfg.SessionSecure = false
	l.cfg.StepCAImage = ""
	if err := os.Remove(l.cfg.SSLCert); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.cfg.SSLKey, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	l.cfg.UploadDir = l.cfg.SSLKey // a file where a directory is expected
	fs := &storefake.FakeStore{PingErr: errors.New("db gone")}
	h := l.handler(t, fs, &testutil.FakeCA{HealthErr: errors.New("ca gone")})
	useFakeExec(t, &fakeExec{stdout: "garbage", exit: 0})

	checks, sum := h.Preflight(context.Background())

	if c := mustStatus(t, checks, "PostgreSQL", "err"); c.Detail != "db gone" {
		t.Errorf("pg detail = %q", c.Detail)
	}
	mustStatus(t, checks, "Step-CA API", "err")
	mustStatus(t, checks, "UI TLS certificate", "err")
	mustStatus(t, checks, "UI TLS private key", "err") // empty file
	mustStatus(t, checks, "Upload directory", "err")
	mustStatus(t, checks, "CA config", "warn")
	mustStatus(t, checks, "step-ca image pin", "warn")
	mustStatus(t, checks, "Disk space", "warn") // unparseable df output
	mustStatus(t, checks, "Session cookie", "warn")
	if sum.Errors < 4 || sum.Warnings < 3 {
		t.Errorf("summary = %+v", sum)
	}
}

func TestCAIntegrity_ProvisionerAndClaimChecks(t *testing.T) {
	t.Run("unknown provisioner", func(t *testing.T) {
		l := newOpsLayout(t, `{"authority":{"provisioners":[{"name":"other","type":"JWK"}]}}`)
		checks, _ := l.handler(t, &storefake.FakeStore{}, &testutil.FakeCA{}).CAIntegrity(context.Background())
		if c := mustStatus(t, checks, "Provisioner", "err"); !strings.Contains(c.Detail, "admin not found") {
			t.Errorf("detail = %q", c.Detail)
		}
	})
	t.Run("short and unparseable claims warn", func(t *testing.T) {
		l := newOpsLayout(t, `{"authority":{"provisioners":[{"name":"admin","type":"JWK","claims":{"defaultTLSCertDuration":"1h","maxTLSCertDuration":"soon"}}]}}`)
		checks, _ := l.handler(t, &storefake.FakeStore{}, &testutil.FakeCA{}).CAIntegrity(context.Background())
		if c := mustStatus(t, checks, "Default TLS duration", "warn"); !strings.Contains(c.Detail, "below expected") {
			t.Errorf("default = %q", c.Detail)
		}
		if c := mustStatus(t, checks, "Max TLS duration", "warn"); !strings.Contains(c.Detail, "not parseable") || !c.Critical {
			t.Errorf("max = %+v", c)
		}
	})
	t.Run("missing claims warn", func(t *testing.T) {
		l := newOpsLayout(t, `{"authority":{"provisioners":[{"name":"admin","type":"JWK"}]}}`)
		checks, _ := l.handler(t, &storefake.FakeStore{}, &testutil.FakeCA{}).CAIntegrity(context.Background())
		if c := mustStatus(t, checks, "Default TLS duration", "warn"); c.Detail != "claim is not set" {
			t.Errorf("detail = %q", c.Detail)
		}
	})
	t.Run("malformed ca.json", func(t *testing.T) {
		l := newOpsLayout(t, `{not json`)
		checks, _ := l.handler(t, &storefake.FakeStore{}, &testutil.FakeCA{}).CAIntegrity(context.Background())
		if c := mustStatus(t, checks, "CA config", "warn"); !strings.Contains(c.Detail, "cannot parse") {
			t.Errorf("detail = %q", c.Detail)
		}
	})
	t.Run("ca health failure is an error", func(t *testing.T) {
		l := newOpsLayout(t, goodCAJSON)
		h := l.handler(t, &storefake.FakeStore{}, &testutil.FakeCA{HealthErr: errors.New("down")})
		checks, sum := h.CAIntegrity(context.Background())
		mustStatus(t, checks, "Step-CA API", "err")
		if sum.Errors == 0 {
			t.Errorf("summary = %+v", sum)
		}
	})
}

func TestCAChain_DetectsExpiredAndMismatchedCertificates(t *testing.T) {
	t.Run("clock past validity", func(t *testing.T) {
		l := newOpsLayout(t, goodCAJSON)
		h := l.handler(t, &storefake.FakeStore{}, &testutil.FakeCA{})
		h.SetClock(clock.NewFake(l.pki.now.Add(30 * 365 * 24 * time.Hour)))
		checks, _ := h.CAIntegrity(context.Background())
		if c := mustStatus(t, checks, "Root CA integrity", "err"); !strings.Contains(c.Detail, "outside validity window") {
			t.Errorf("root = %q", c.Detail)
		}
		mustStatus(t, checks, "Intermediate CA integrity", "err")
		mustStatus(t, checks, "Full chain", "err")
	})
	t.Run("intermediate not signed by root", func(t *testing.T) {
		l := newOpsLayout(t, goodCAJSON)
		other := newTestPKI(t, "other.example.com", time.Hour)
		b, err := os.ReadFile(other.interPth) //nolint:gosec // G304: test fixture path
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(filepath.Dir(l.cfg.RootCert), "intermediate_ca.crt"), b, 0o600); err != nil { //nolint:gosec // G703: test fixture path under t.TempDir
			t.Fatal(err)
		}
		checks, _ := l.handler(t, &storefake.FakeStore{}, &testutil.FakeCA{}).CAIntegrity(context.Background())
		mustStatus(t, checks, "Intermediate CA integrity", "err")
		mustStatus(t, checks, "Full chain", "err")
	})
	t.Run("leaf presented as root is not a CA", func(t *testing.T) {
		l := newOpsLayout(t, goodCAJSON)
		b, _ := os.ReadFile(l.cfg.SSLCert)                             //nolint:gosec // G304: test fixture path
		if err := os.WriteFile(l.cfg.RootCert, b, 0o600); err != nil { //nolint:gosec // G703: test fixture path under t.TempDir
			t.Fatal(err)
		}
		checks, _ := l.handler(t, &storefake.FakeStore{}, &testutil.FakeCA{}).CAIntegrity(context.Background())
		if c := mustStatus(t, checks, "Root CA integrity", "err"); !strings.Contains(c.Detail, "not marked as CA") {
			t.Errorf("root = %q", c.Detail)
		}
	})
	t.Run("unreadable root and intermediate", func(t *testing.T) {
		l := newOpsLayout(t, goodCAJSON)
		if err := os.Remove(filepath.Join(filepath.Dir(l.cfg.RootCert), "intermediate_ca.crt")); err != nil {
			t.Fatal(err)
		}
		checks, _ := l.handler(t, &storefake.FakeStore{}, &testutil.FakeCA{}).CAIntegrity(context.Background())
		mustStatus(t, checks, "Intermediate CA integrity", "err")
		if err := os.Remove(l.cfg.RootCert); err != nil {
			t.Fatal(err)
		}
		checks, _ = l.handler(t, &storefake.FakeStore{}, &testutil.FakeCA{}).CAIntegrity(context.Background())
		mustStatus(t, checks, "Root CA integrity", "err")
	})
}

func TestReadPEMCert_ErrorKinds(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := map[string]struct{ path, want string }{
		"missing":   {filepath.Join(dir, "absent"), "not readable"},
		"no pem":    {write("a", "plain text"), "does not contain a PEM block"},
		"wrong typ": {write("b", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}}))), "expected CERTIFICATE"},
		"bad der":   {write("c", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2}}))), "not a valid certificate"},
	}
	for name, tc := range cases {
		if _, err := readPEMCert(tc.path); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

func TestCheckProvisionerPasswordSync_MissingOrEmptyPasswordFileIsAnError(t *testing.T) {
	l := newOpsLayout(t, goodCAJSON)
	h := l.handler(t, &storefake.FakeStore{}, &testutil.FakeCA{})
	var checks []HealthCheck

	if err := os.WriteFile(l.cfg.PasswordFile, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.checkProvisionerPasswordSync(&checks)
	if c := mustStatus(t, checks, "Provisioner password sync", "err"); !strings.Contains(c.Detail, "is empty") {
		t.Errorf("empty = %q", c.Detail)
	}
	l.cfg.PasswordFile = filepath.Join(l.base, "absent")
	checks = nil
	h.checkProvisionerPasswordSync(&checks)
	mustStatus(t, checks, "Provisioner password sync", "err")
}

func TestStepCAImagePin_Variants(t *testing.T) {
	h := newMinimalHandler(&config.Config{})
	for image, want := range map[string]string{
		"":                         "warn",
		"smallstep/step-ca":        "warn",
		"smallstep/step-ca:latest": "warn",
		"smallstep/step-ca:0.29":   "ok",
	} {
		h.cfg.StepCAImage = image
		var checks []HealthCheck
		h.checkStepCAImagePin(&checks)
		if checks[0].Status != want {
			t.Errorf("image %q = %s, want %s", image, checks[0].Status, want)
		}
	}
}

func TestClaimString(t *testing.T) {
	if claimString(nil, "k") != "" || claimString(map[string]interface{}{"k": nil}, "k") != "" || claimString(map[string]interface{}{}, "k") != "" {
		t.Error("absent claims must be empty")
	}
	if claimString(map[string]interface{}{"k": "8760h"}, "k") != "8760h" || claimString(map[string]interface{}{"k": 42}, "k") != "42" {
		t.Error("string and numeric claims must stringify")
	}
}

func TestCheckDisk_ThresholdsAndFailures(t *testing.T) {
	h := newMinimalHandler(&config.Config{})
	df := func(availKB string) string {
		return "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/x 99999999 1 " + availKB + " 1% /data\n"
	}
	cases := []struct {
		name string
		fx   *fakeExec
		want string
	}{
		{"plenty", &fakeExec{stdout: df("5242880")}, "ok"},
		{"low", &fakeExec{stdout: df("524288")}, "warn"},
		{"critical", &fakeExec{stdout: df("1024")}, "err"},
		{"df fails", &fakeExec{exit: 1}, "warn"},
		{"short output", &fakeExec{stdout: "x y"}, "warn"},
		{"non numeric", &fakeExec{stdout: "a b c d e f g h i j k l m"}, "warn"},
	}
	for _, tc := range cases {
		useFakeExec(t, tc.fx)
		var checks []HealthCheck
		h.checkDisk(&checks, "/data")
		if len(checks) != 1 || checks[0].Status != tc.want {
			t.Errorf("%s: %+v, want %s", tc.name, checks, tc.want)
		}
		if tc.want == "err" && !checks[0].Critical {
			t.Errorf("%s: low disk must be critical", tc.name)
		}
	}
	var none []HealthCheck
	h.checkDisk(&none, "")
	if len(none) != 0 {
		t.Error("empty path must be skipped")
	}
}

func TestRunCheck_TimeoutReportsDeadline(t *testing.T) {
	useFakeExec(t, &fakeExec{sleep: true})
	_, err := runCheck(context.Background(), 150*time.Millisecond, "df")
	if err == nil || !strings.Contains(err.Error(), "timeout after") {
		t.Errorf("err = %v", err)
	}
}

func TestCheckFileAndDir_Variants(t *testing.T) {
	h := newMinimalHandler(&config.Config{})
	dir := t.TempDir()
	full := filepath.Join(dir, "full")
	if err := os.WriteFile(full, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	var checks []HealthCheck
	h.checkFile(&checks, "dir-as-file", dir, true)
	h.checkFile(&checks, "full", full, false)
	h.checkDir(&checks, "file-as-dir", full, true)
	h.checkDir(&checks, "missing-dir", filepath.Join(dir, "absent"), true)
	mustStatus(t, checks, "dir-as-file", "err")
	if c := mustStatus(t, checks, "full", "ok"); c.Critical || !strings.Contains(c.Detail, "4 bytes") {
		t.Errorf("full = %+v", c)
	}
	mustStatus(t, checks, "file-as-dir", "err")
	mustStatus(t, checks, "missing-dir", "err")

	// A read-only directory is readable but not writable: a warning, not an error.
	ro := filepath.Join(dir, "ro")
	if err := os.Mkdir(ro, 0o500); err != nil { //nolint:gosec // G301: deliberately read-only
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		checks = nil
		h.checkDir(&checks, "ro", ro, false)
		mustStatus(t, checks, "ro", "warn")
	}
}

func TestSummarizeHealth_CountsByStatus(t *testing.T) {
	got := summarizeHealth([]HealthCheck{{Status: "ok"}, {Status: "ok"}, {Status: "warn"}, {Status: "err"}, {Status: "other"}})
	if got != (HealthSummary{OK: 2, Warnings: 1, Errors: 1}) {
		t.Errorf("summary = %+v", got)
	}
}

func TestCAHealthErr_ConstructionFailureSurfacesAndIsRetried(t *testing.T) {
	h := newMinimalHandler(&config.Config{RootCert: filepath.Join(t.TempDir(), "absent.crt"), CAURL: "https://ca.invalid"})
	if err := h.caHealthErr(context.Background()); err == nil {
		t.Fatal("missing root cert must fail client construction")
	}
	h.SetCAClient(&testutil.FakeCA{})
	if err := h.caHealthErr(context.Background()); err != nil {
		t.Errorf("after injecting a client: %v", err)
	}
}
