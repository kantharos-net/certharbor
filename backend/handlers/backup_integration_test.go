//go:build integration

package handlers

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"certharbor/config"
	appdb "certharbor/db"
	"certharbor/internal/testutil/pgtest"
)

// requireTool skips when a PostgreSQL client binary is missing, or fails under
// CERTHARBOR_INTEGRATION_REQUIRED=1 so CI cannot pass without the real round trip.
func requireTool(t *testing.T, name string) {
	t.Helper()
	if _, err := exec.LookPath(name); err != nil {
		if pgtest.Required() {
			t.Fatalf("%s not on PATH and CERTHARBOR_INTEGRATION_REQUIRED=1", name)
		}
		t.Skipf("%s not on PATH, skipping", name)
	}
}

// tableDump returns every public table as sorted JSON rows, keyed by table.
func tableDump(t *testing.T, conn *sql.DB) map[string][]string {
	t.Helper()
	rows, err := conn.Query(`SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename`)
	if err != nil {
		t.Fatalf("list tables: %v", err)
	}
	var tables []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatalf("scan: %v", err)
		}
		tables = append(tables, n)
	}
	_ = rows.Close()
	out := map[string][]string{}
	for _, tbl := range tables {
		r, err := conn.Query(fmt.Sprintf(`SELECT to_jsonb(x)::text FROM %q x ORDER BY 1`, tbl))
		if err != nil {
			t.Fatalf("dump %s: %v", tbl, err)
		}
		out[tbl] = []string{}
		for r.Next() {
			var s string
			if err := r.Scan(&s); err != nil {
				t.Fatalf("scan %s: %v", tbl, err)
			}
			out[tbl] = append(out[tbl], s)
		}
		_ = r.Close()
	}
	return out
}

// bundleMember reads one file out of a backup .tgz bundle.
func bundleMember(t *testing.T, bundle, name string) []byte {
	t.Helper()
	f, err := os.Open(bundle) //nolint:gosec // G304: path returned by BackupFilePath in this test
	if err != nil {
		t.Fatalf("open bundle: %v", err)
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip: %v", err)
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			t.Fatalf("%s not in bundle", name)
		}
		if err != nil {
			t.Fatalf("tar: %v", err)
		}
		if strings.HasSuffix(hdr.Name, name) {
			b, err := io.ReadAll(tr) //nolint:gosec // G110: bounded test fixture
			if err != nil {
				t.Fatalf("read member: %v", err)
			}
			return b
		}
	}
}

// TestIntegration_BackupRoundTrip seeds a database, takes a backup through the
// real CreateBackup (pg_dump), loads the bundled SQL into a fresh database with
// psql and expects identical rows. There is no restore product code; psql is the
// documented restore path.
func TestIntegration_BackupRoundTrip(t *testing.T) {
	requireTool(t, "pg_dump")
	requireTool(t, "psql")
	src := pgtest.OpenDB(t, appdb.InitSchema)

	if err := appdb.CreateUser(src, "backup-viewer", "hash-viewer", "viewer"); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	for i, q := range []string{
		`INSERT INTO certificates (name,domain,serial,status,key_type) VALUES ('rt-a','a.example.com','RT-SN-1','active','EC:P-256')`,
		`INSERT INTO certificates (name,domain,serial,status,key_type) VALUES ('rt-b','b.example.com','RT-SN-2','revoked','RSA:2048')`,
		`INSERT INTO cert_history (action,cert_name,domain,details,username,role) VALUES ('issue','rt-a','a.example.com','quoted '' text, and a tab	here','admin','admin')`,
		`INSERT INTO auth_log (username,ip,success,reason) VALUES ('backup-viewer','192.0.2.7',false,'bad password')`,
	} {
		if _, err := src.Exec(q); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}
	want := tableDump(t, src)
	if len(want["users"]) < 2 || len(want["certificates"]) != 2 {
		t.Fatalf("seed incomplete: users=%d certificates=%d", len(want["users"]), len(want["certificates"]))
	}

	h := &Handler{
		db: src,
		cfg: &config.Config{
			DatabaseURL: pgtest.DSN(),
			BackupDir:   t.TempDir(),
			CertsDir:    t.TempDir(),
			UploadDir:   t.TempDir(),
		},
	}
	rec, err := h.CreateBackup(context.Background())
	if err != nil {
		t.Fatalf("CreateBackup: %v", err)
	}
	bundle, err := h.BackupFilePath(rec.ID)
	if err != nil {
		t.Fatalf("BackupFilePath: %v", err)
	}
	sqlDump := bundleMember(t, bundle, "postgres-certharbor.sql")
	if !bytes.Contains(sqlDump, []byte("rt-a")) {
		t.Fatal("postgres-certharbor.sql in the bundle does not contain the seeded rows")
	}

	dst, dstDSN := pgtest.ScratchDB(t)
	// A pg_dump newer than the server (the runner ships 17+, the service is 16)
	// emits SET transaction_timeout, which the older server rejects.
	sqlDump = regexp.MustCompile(`(?m)^SET transaction_timeout = .*\n`).ReplaceAll(sqlDump, nil)
	cmd := exec.CommandContext(context.Background(), "psql", "-v", "ON_ERROR_STOP=1", "-q", "-d", dstDSN) //nolint:gosec // G204: DSN from test env
	cmd.Stdin = bytes.NewReader(sqlDump)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("psql restore: %v\n%s", err, out)
	}

	got := tableDump(t, dst)
	for tbl, rows := range want {
		if strings.Join(got[tbl], "\n") != strings.Join(rows, "\n") {
			t.Errorf("table %s differs after restore:\nwant %v\ngot  %v", tbl, rows, got[tbl])
		}
	}
	if len(got) != len(want) {
		t.Errorf("restored %d tables, source has %d", len(got), len(want))
	}
}
