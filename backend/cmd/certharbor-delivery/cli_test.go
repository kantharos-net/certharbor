package main

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"certharbor/delivery"
	"certharbor/models"
)

// stubDriver lets tests hold a real *sql.DB that never touches a network:
// sql.Open is lazy and the fakes below never issue a query.
type stubDriver struct{}

func (stubDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("stub driver: no connections")
}

var registerStub sync.Once

func stubDB(t *testing.T) *sql.DB {
	t.Helper()
	registerStub.Do(func() { sql.Register("cli-test-stub", stubDriver{}) })
	db, err := sql.Open("cli-test-stub", "")
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	return db
}

type fakeStore struct {
	targets   []*models.DeliveryTarget
	bindings  []*models.DeliveryBinding
	listErr   error
	upserted  []string
	upsertErr error
}

func (f *fakeStore) ListTargets(context.Context) ([]*models.DeliveryTarget, error) {
	return f.targets, f.listErr
}

func (f *fakeStore) ListAllBindings(context.Context) ([]*models.DeliveryBinding, error) {
	return f.bindings, nil
}

func (f *fakeStore) UpsertTarget(_ context.Context, t *models.DeliveryTarget) error {
	f.upserted = append(f.upserted, "target:"+t.Name)
	if f.upsertErr == nil {
		stored := *t
		if stored.ID == "" {
			stored.ID = "id-" + t.Name
		}
		f.targets = append(f.targets, &stored)
	}
	return f.upsertErr
}

func (f *fakeStore) UpsertBinding(_ context.Context, b *models.DeliveryBinding) error {
	f.upserted = append(f.upserted, "binding:"+b.CertificateName)
	return f.upsertErr
}

type fakeAudit struct{ records []bool }

func (a *fakeAudit) Record(success bool, _ string) { a.records = append(a.records, success) }

type testEnv struct {
	c      *cli
	stdout *bytes.Buffer
	stderr *bytes.Buffer
	store  *fakeStore
	audit  *fakeAudit
	env    map[string]string
	files  map[string][]byte
	dsns   []string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	e := &testEnv{
		stdout: &bytes.Buffer{},
		stderr: &bytes.Buffer{},
		store:  &fakeStore{},
		audit:  &fakeAudit{},
		env:    map[string]string{"POSTGRES_PASSWORD": "pw"},
		files:  map[string][]byte{},
	}
	e.c = &cli{
		getenv: func(k string) string { return e.env[k] },
		readFile: func(p string) ([]byte, error) {
			if b, ok := e.files[p]; ok {
				return b, nil
			}
			return nil, os.ErrNotExist
		},
		writeFile: func(p string, b []byte, _ os.FileMode) error {
			e.files[p] = b
			return nil
		},
		stdout: e.stdout,
		stderr: e.stderr,
		connect: func(dsn string) (*sql.DB, error) {
			e.dsns = append(e.dsns, dsn)
			return stubDB(t), nil
		},
		registryStore: func(*sql.DB) delivery.RegistryStore { return e.store },
		auditor:       func(*sql.DB) delivery.AuditRecorder { return e.audit },
	}
	return e
}

func TestRunUnknownCommandPrintsUsage(t *testing.T) {
	e := newTestEnv(t)
	err := e.c.run([]string{"certharbor-delivery", "bogus"})
	if err == nil || !strings.Contains(err.Error(), `unknown command "bogus"`) {
		t.Fatalf("err = %v, want unknown command error", err)
	}
	if !strings.Contains(e.stderr.String(), "usage: certharbor-delivery [run|export|import <file>]") {
		t.Errorf("stderr = %q, want usage line", e.stderr.String())
	}
	if len(e.dsns) != 0 {
		t.Errorf("connected to the database for an unknown command: %v", e.dsns)
	}
}

func TestRunDispatchesToSubcommands(t *testing.T) {
	e := newTestEnv(t)
	if err := e.c.run([]string{"x", "export"}); err != nil {
		t.Fatalf("export: %v", err)
	}
	if !strings.Contains(e.stdout.String(), "targets") {
		t.Errorf("export did not write a document to stdout: %q", e.stdout.String())
	}
	if err := e.c.run([]string{"x", "import"}); err == nil || !strings.Contains(err.Error(), "missing <file>") {
		t.Errorf("import without file: err = %v", err)
	}
}

//nolint:gosec // fixture passwords, not real credentials
func TestDatabaseURL(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		files   map[string][]byte
		want    string
		wantErr string
	}{
		{
			name: "DATABASE_URL wins over everything",
			env:  map[string]string{"DATABASE_URL": "postgres://explicit", "POSTGRES_PASSWORD": "ignored"},
			want: "postgres://explicit",
		},
		{
			name: "defaults with password env",
			env:  map[string]string{"POSTGRES_PASSWORD": "pw"},
			want: "postgres://certharbor:pw@postgres:5432/certharbor?sslmode=disable",
		},
		{
			name: "all parts overridden",
			env: map[string]string{
				"POSTGRES_PASSWORD": "pw", "POSTGRES_HOST": "db.local", "POSTGRES_PORT": "6543",
				"POSTGRES_USER": "svc", "POSTGRES_DB": "inv",
			},
			want: "postgres://svc:pw@db.local:6543/inv?sslmode=disable",
		},
		{
			name:  "password from file",
			env:   map[string]string{"POSTGRES_PASSWORD_FILE": "/run/secrets/pw"},
			files: map[string][]byte{"/run/secrets/pw": []byte("filepw")},
			want:  "postgres://certharbor:filepw@postgres:5432/certharbor?sslmode=disable",
		},
		{
			name: "password env beats password file",
			env:  map[string]string{"POSTGRES_PASSWORD": "envpw", "POSTGRES_PASSWORD_FILE": "/run/secrets/pw"},
			files: map[string][]byte{
				"/run/secrets/pw": []byte("filepw"),
			},
			want: "postgres://certharbor:envpw@postgres:5432/certharbor?sslmode=disable",
		},
		{
			name:    "unreadable password file means missing password",
			env:     map[string]string{"POSTGRES_PASSWORD_FILE": "/nope"},
			wantErr: "neither DATABASE_URL nor POSTGRES_PASSWORD",
		},
		{
			name:    "no credentials at all",
			env:     map[string]string{},
			wantErr: "neither DATABASE_URL nor POSTGRES_PASSWORD",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			e.env = tt.env
			for k, v := range tt.files {
				e.files[k] = v
			}
			got, err := e.c.databaseURL()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("got %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

//nolint:gosec // fixture password, not a real credential
func TestDatabaseURLPercentEncodesPassword(t *testing.T) {
	e := newTestEnv(t)
	e.env["POSTGRES_PASSWORD"] = "a+b/c@d:e"
	got, err := e.c.databaseURL()
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("DSN does not parse: %v", err)
	}
	if pw, _ := u.User.Password(); pw != "a+b/c@d:e" {
		t.Errorf("round-tripped password = %q", pw)
	}
	if u.Host != "postgres:5432" {
		t.Errorf("host = %q, want postgres:5432 (an unescaped @ would shift it)", u.Host)
	}
}

func TestTickInterval(t *testing.T) {
	tests := []struct {
		val  string
		want time.Duration
	}{
		{"", 5 * time.Minute},
		{"30s", 30 * time.Second},
		{"not-a-duration", 5 * time.Minute},
	}
	for _, tt := range tests {
		e := newTestEnv(t)
		e.env["DELIVERY_TICK_INTERVAL"] = tt.val
		if got := e.c.tickInterval(); got != tt.want {
			t.Errorf("DELIVERY_TICK_INTERVAL=%q: got %v, want %v", tt.val, got, tt.want)
		}
	}
}

func TestAlertAfterFailures(t *testing.T) {
	tests := []struct {
		val  string
		want int
	}{
		{"", 3},
		{"7", 7},
		{"0", 3},
		{"-2", 3},
		{"many", 3},
	}
	for _, tt := range tests {
		e := newTestEnv(t)
		e.env["DELIVERY_ALERT_AFTER_FAILURES"] = tt.val
		if got := e.c.alertAfterFailures(); got != tt.want {
			t.Errorf("DELIVERY_ALERT_AFTER_FAILURES=%q: got %d, want %d", tt.val, got, tt.want)
		}
	}
}

func seededStore() *fakeStore {
	return &fakeStore{
		targets:  []*models.DeliveryTarget{{ID: "t1", Name: "acm-prod", Type: "acm"}},
		bindings: []*models.DeliveryBinding{{TargetID: "t1", CertificateName: "web", Enabled: true}},
	}
}

func TestExportToStdout(t *testing.T) {
	e := newTestEnv(t)
	e.store = seededStore()
	if err := e.c.cmdExport(nil); err != nil {
		t.Fatal(err)
	}
	out := e.stdout.String()
	if !strings.Contains(out, "name: acm-prod") || !strings.Contains(out, "certificate: web") {
		t.Errorf("stdout missing exported entries:\n%s", out)
	}
	if len(e.files) != 0 {
		t.Errorf("stdout export wrote files: %v", e.files)
	}
}

func TestExportToFileRoundTripsThroughImport(t *testing.T) {
	e := newTestEnv(t)
	e.store = seededStore()
	if err := e.c.cmdExport([]string{"-out", "/tmp/reg.yaml"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.stdout.String(), "exported registry to /tmp/reg.yaml") {
		t.Errorf("stdout = %q", e.stdout.String())
	}
	if _, ok := e.files["/tmp/reg.yaml"]; !ok {
		t.Fatal("export file not written")
	}

	// Feed the exported bytes into a fresh, empty store through import.
	e.store = &fakeStore{}
	if err := e.c.cmdImport([]string{"/tmp/reg.yaml"}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(e.store.upserted, ","); got != "target:acm-prod,binding:web" {
		t.Errorf("upserted = %q", got)
	}
	if !strings.Contains(e.stdout.String(), "import applied: targets: +1 created") {
		t.Errorf("stdout = %q", e.stdout.String())
	}
}

func TestExportErrors(t *testing.T) {
	t.Run("bad flag", func(t *testing.T) {
		e := newTestEnv(t)
		if err := e.c.cmdExport([]string{"-nope"}); err == nil {
			t.Fatal("want flag parse error")
		}
	})
	t.Run("missing credentials", func(t *testing.T) {
		e := newTestEnv(t)
		e.env = map[string]string{}
		err := e.c.cmdExport(nil)
		if err == nil || !strings.Contains(err.Error(), "resolving database URL") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("store failure", func(t *testing.T) {
		e := newTestEnv(t)
		e.store.listErr = errors.New("boom")
		err := e.c.cmdExport(nil)
		if err == nil || !strings.Contains(err.Error(), "export failed") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("write failure", func(t *testing.T) {
		e := newTestEnv(t)
		e.c.writeFile = func(string, []byte, os.FileMode) error { return errors.New("disk full") }
		err := e.c.cmdExport([]string{"-out", "/x"})
		if err == nil || !strings.Contains(err.Error(), "writing /x") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestExportWritesOwnerOnlyFile(t *testing.T) {
	e := newTestEnv(t)
	var mode os.FileMode
	e.c.writeFile = func(_ string, b []byte, m os.FileMode) error {
		mode = m
		return os.WriteFile(filepath.Join(t.TempDir(), "r.yaml"), b, m)
	}
	if err := e.c.cmdExport([]string{"-out", "ignored"}); err != nil {
		t.Fatal(err)
	}
	if mode != 0o600 {
		t.Errorf("mode = %o, want 600", mode)
	}
}

func TestImportErrors(t *testing.T) {
	t.Run("unreadable file", func(t *testing.T) {
		e := newTestEnv(t)
		err := e.c.cmdImport([]string{"/missing.yaml"})
		if err == nil || !strings.Contains(err.Error(), "reading file failed") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("invalid yaml", func(t *testing.T) {
		e := newTestEnv(t)
		e.files["/bad.yaml"] = []byte("targets: [unclosed")
		err := e.c.cmdImport([]string{"/bad.yaml"})
		if err == nil || !strings.Contains(err.Error(), "parsing file failed") {
			t.Fatalf("err = %v", err)
		}
		if len(e.dsns) != 0 {
			t.Error("connected to the database before the file parsed")
		}
	})
	t.Run("connection error", func(t *testing.T) {
		e := newTestEnv(t)
		e.files["/ok.yaml"] = []byte("targets: []\n")
		e.c.connect = func(string) (*sql.DB, error) { return nil, errors.New("cannot connect to database: refused") }
		err := e.c.cmdImport([]string{"/ok.yaml"})
		if err == nil || !strings.Contains(err.Error(), "refused") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("store failure", func(t *testing.T) {
		e := newTestEnv(t)
		e.files["/ok.yaml"] = []byte("targets: []\n")
		e.store.listErr = errors.New("boom")
		err := e.c.cmdImport([]string{"/ok.yaml"})
		if err == nil || !strings.Contains(err.Error(), "import failed") {
			t.Fatalf("err = %v", err)
		}
	})
}

type fakeTicker struct {
	mu      sync.Mutex
	calls   int
	err     error
	onCall  func(n int)
	callCtx context.Context
}

func (f *fakeTicker) Tick(ctx context.Context) error {
	f.mu.Lock()
	f.calls++
	n := f.calls
	f.callCtx = ctx
	f.mu.Unlock()
	if f.onCall != nil {
		f.onCall(n)
	}
	return f.err
}

func TestRunReconcilerTicksImmediatelyThenStopsOnCancel(t *testing.T) {
	e := newTestEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ft := &fakeTicker{err: errors.New("tick failed, loop must continue")}
	ticks := make(chan time.Time)
	var gotAlert int
	var gotInterval time.Duration
	var stopped bool
	e.env["DELIVERY_ALERT_AFTER_FAILURES"] = "5"
	e.env["DELIVERY_TICK_INTERVAL"] = "1m"
	e.c.newReconciler = func(_ *sql.DB, alertAfter int) ticker {
		gotAlert = alertAfter
		return ft
	}
	e.c.newTicker = func(d time.Duration) (<-chan time.Time, func()) {
		gotInterval = d
		return ticks, func() { stopped = true }
	}
	e.c.signalContext = func() (context.Context, context.CancelFunc) { return ctx, cancel }
	// Cancel on the second tick: proves the first ran immediately and the
	// ticker channel drives later ones.
	ft.onCall = func(n int) {
		if n == 2 {
			cancel()
		}
	}

	done := make(chan error, 1)
	go func() { done <- e.c.runReconciler() }()
	ticks <- time.Now()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runReconciler: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("loop did not stop after cancel")
	}
	if ft.calls != 2 {
		t.Errorf("Tick calls = %d, want 2 (immediate + one scheduled)", ft.calls)
	}
	if gotAlert != 5 || gotInterval != time.Minute {
		t.Errorf("alertAfter=%d interval=%v, want 5 and 1m", gotAlert, gotInterval)
	}
	if !stopped {
		t.Error("ticker was not stopped on exit")
	}
}

func TestRunReconcilerExitsImmediatelyWhenAlreadyCancelled(t *testing.T) {
	e := newTestEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ft := &fakeTicker{}
	e.c.newReconciler = func(*sql.DB, int) ticker { return ft }
	e.c.newTicker = func(time.Duration) (<-chan time.Time, func()) { return make(chan time.Time), func() {} }
	e.c.signalContext = func() (context.Context, context.CancelFunc) { return ctx, cancel }

	if err := e.c.run([]string{"x", "run"}); err != nil {
		t.Fatal(err)
	}
	if ft.calls != 1 {
		t.Errorf("Tick calls = %d, want exactly the immediate first tick", ft.calls)
	}
}

func TestRunReconcilerConnectError(t *testing.T) {
	e := newTestEnv(t)
	e.c.connect = func(string) (*sql.DB, error) { return nil, errors.New("down") }
	if err := e.c.run([]string{"x"}); err == nil || !strings.Contains(err.Error(), "down") {
		t.Fatalf("err = %v", err)
	}
	e.env = map[string]string{}
	if err := e.c.run([]string{"x"}); err == nil || !strings.Contains(err.Error(), "resolving database URL") {
		t.Fatalf("err = %v", err)
	}
}
