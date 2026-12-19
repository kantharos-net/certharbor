//go:build integration

package db

import (
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"

	"certharbor/internal/testutil/pgtest"
)

// columnSnapshot lists every public column as "table.column type default null".
func columnSnapshot(t *testing.T, conn *sql.DB) []string {
	t.Helper()
	rows, err := conn.Query(`SELECT table_name, column_name, data_type, COALESCE(column_default,''), is_nullable
		FROM information_schema.columns WHERE table_schema='public' ORDER BY table_name, column_name`)
	if err != nil {
		t.Fatalf("column snapshot: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var tbl, col, typ, def, null string
		if err := rows.Scan(&tbl, &col, &typ, &def, &null); err != nil {
			t.Fatalf("scan: %v", err)
		}
		out = append(out, fmt.Sprintf("%s.%s %s default=%q null=%s", tbl, col, typ, def, null))
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	return out
}

type columnInfo struct {
	dataType, def, nullable string
}

func column(t *testing.T, conn *sql.DB, table, col string) columnInfo {
	t.Helper()
	var c columnInfo
	err := conn.QueryRow(`SELECT data_type, COALESCE(column_default,''), is_nullable FROM information_schema.columns
		WHERE table_schema='public' AND table_name=$1 AND column_name=$2`, table, col).Scan(&c.dataType, &c.def, &c.nullable)
	if err != nil {
		t.Fatalf("column %s.%s missing: %v", table, col, err)
	}
	return c
}

func scalar(t *testing.T, conn *sql.DB, query string, args ...any) string {
	t.Helper()
	var s string
	if err := conn.QueryRow(query, args...).Scan(&s); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return s
}

func TestIntegration_InitSchema_BuildsFullSchemaOnEmptyDatabase(t *testing.T) {
	t.Setenv("CERTHARBOR_ADMIN_PASSWORD", "IntegrationTest123!")
	conn, _ := pgtest.ScratchDB(t)
	if got := scalar(t, conn, `SELECT COUNT(*)::text FROM pg_tables WHERE schemaname='public'`); got != "0" {
		t.Fatalf("scratch database not empty: %s tables", got)
	}
	if err := InitSchema(conn); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	for _, tbl := range []string{"users", "auth_log", "certificates", "cert_history", "user_recovery_codes"} {
		if got := scalar(t, conn, `SELECT to_regclass('public.'||$1) IS NOT NULL`, tbl); got != "true" {
			t.Errorf("table %s not created", tbl)
		}
	}
	if c := column(t, conn, "users", "auth_source"); c.nullable != "NO" || !strings.Contains(c.def, "'local'") {
		t.Errorf("users.auth_source: %+v, want NOT NULL default 'local'", c)
	}
	if c := column(t, conn, "users", "session_epoch"); c.nullable != "NO" || c.dataType != "integer" || !strings.HasPrefix(c.def, "0") {
		t.Errorf("users.session_epoch: %+v, want integer NOT NULL default 0", c)
	}
	column(t, conn, "certificates", "issue_duration")
	if got := scalar(t, conn, `SELECT username||'/'||role||'/'||auth_source||'/'||session_epoch FROM users`); got != "admin/admin/local/0" {
		t.Errorf("seeded user = %q, want admin/admin/local/0", got)
	}
}

func TestIntegration_InitSchema_RepeatRunChangesNothing(t *testing.T) {
	t.Setenv("CERTHARBOR_ADMIN_PASSWORD", "IntegrationTest123!")
	conn, _ := pgtest.ScratchDB(t)
	if err := InitSchema(conn); err != nil {
		t.Fatalf("first InitSchema: %v", err)
	}
	before := strings.Join(columnSnapshot(t, conn), "\n")
	hash := scalar(t, conn, `SELECT password_hash FROM users WHERE username='admin'`)

	if err := InitSchema(conn); err != nil {
		t.Fatalf("second InitSchema: %v", err)
	}
	if after := strings.Join(columnSnapshot(t, conn), "\n"); after != before {
		t.Errorf("schema changed on second run:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if got := scalar(t, conn, `SELECT COUNT(*)::text FROM users`); got != "1" {
		t.Errorf("users after second run = %s, want 1 (admin must not be reseeded)", got)
	}
	if got := scalar(t, conn, `SELECT password_hash FROM users WHERE username='admin'`); got != hash {
		t.Error("admin password hash changed on second run")
	}
}

func TestIntegration_InitSchema_UpgradesFrozenOldSchema(t *testing.T) {
	t.Setenv("CERTHARBOR_ADMIN_PASSWORD", "IntegrationTest123!")
	conn, _ := pgtest.ScratchDB(t)
	snapshot, err := os.ReadFile("testdata/schema_v0.sql")
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	if _, err := conn.Exec(string(snapshot)); err != nil {
		t.Fatalf("load frozen schema: %v", err)
	}
	// Sanity: the snapshot really predates the migrations.
	for _, col := range []string{"auth_source", "session_epoch", "theme"} {
		if got := scalar(t, conn, `SELECT COUNT(*)::text FROM information_schema.columns WHERE table_name='users' AND column_name=$1`, col); got != "0" {
			t.Fatalf("snapshot already has users.%s", col)
		}
	}

	if err := InitSchema(conn); err != nil {
		t.Fatalf("InitSchema on old schema: %v", err)
	}

	// Existing rows survive, and no admin is seeded over a populated table.
	if got := scalar(t, conn, `SELECT COUNT(*)::text FROM users`); got != "2" {
		t.Errorf("users = %s, want the 2 legacy rows only", got)
	}
	if got := scalar(t, conn, `SELECT password_hash FROM users WHERE username='legacy-admin'`); got != "pbkdf2:legacy-local-hash" {
		t.Errorf("legacy hash rewritten: %q", got)
	}
	if got := scalar(t, conn, `SELECT serial FROM certificates WHERE name='legacy-cert'`); got != "SN-LEGACY-1" {
		t.Errorf("legacy certificate lost: %q", got)
	}

	// New columns: defaults applied to old rows, backfill classifies OIDC rows.
	if c := column(t, conn, "users", "auth_source"); c.nullable != "NO" || !strings.Contains(c.def, "'local'") {
		t.Errorf("users.auth_source: %+v", c)
	}
	if c := column(t, conn, "users", "session_epoch"); c.nullable != "NO" || !strings.HasPrefix(c.def, "0") {
		t.Errorf("users.session_epoch: %+v", c)
	}
	for user, want := range map[string]string{"legacy-admin": "local", "sso-user": "oidc"} {
		if got := scalar(t, conn, `SELECT auth_source FROM users WHERE username=$1`, user); got != want {
			t.Errorf("auth_source[%s] = %q, want %q", user, got, want)
		}
		if got := scalar(t, conn, `SELECT session_epoch::text FROM users WHERE username=$1`, user); got != "0" {
			t.Errorf("session_epoch[%s] = %s, want 0", user, got)
		}
	}
	if got := scalar(t, conn, `SELECT theme||'|'||display_name||'|'||is_temporary::text FROM users WHERE username='legacy-admin'`); got != "dark||false" {
		t.Errorf("profile defaults = %q, want dark||false", got)
	}

	// The backfill is keyed on the OIDC sentinel hash, so a rerun re-applies it
	// to a row that drifted back to 'local'.
	if _, err := conn.Exec(`UPDATE users SET auth_source='local' WHERE username='sso-user'`); err != nil {
		t.Fatalf("flip auth_source: %v", err)
	}
	if err := InitSchema(conn); err != nil {
		t.Fatalf("second InitSchema: %v", err)
	}
	if got := scalar(t, conn, `SELECT auth_source FROM users WHERE username='sso-user'`); got != "oidc" {
		t.Errorf("auth_source[sso-user] after rerun = %q, want oidc", got)
	}
}
