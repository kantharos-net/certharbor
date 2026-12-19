//go:build integration

// Package testutil holds helpers shared by the integration tier. It must not
// import certharbor/db: package db's own integration tests import this one.
package testutil

import (
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"

	_ "github.com/lib/pq" // Postgres driver registration
)

const (
	dsnEnv      = "INTEGRATION_DB_DSN"
	requiredEnv = "CERTHARBOR_INTEGRATION_REQUIRED"
	// defaultDSN matches the postgres service in the CI integration job.
	defaultDSN = "postgres://certharbor_test:certharbor_test@localhost:5432/certharbor_test?sslmode=disable" //nolint:gosec // G101: public CI service credential
)

// DSN returns the integration Postgres DSN from INTEGRATION_DB_DSN, falling
// back to the CI service definition.
func DSN() string {
	if dsn := os.Getenv(dsnEnv); dsn != "" {
		return dsn
	}
	return defaultDSN
}

// Required reports whether an unreachable database must fail the run
// instead of skipping the test (CERTHARBOR_INTEGRATION_REQUIRED=1).
func Required() bool {
	return os.Getenv(requiredEnv) == "1"
}

// OpenDB connects to the integration Postgres and runs initSchema. A missing
// database skips the test, or fails it when CERTHARBOR_INTEGRATION_REQUIRED=1.
// Cleanup truncates every table in the public schema so each test starts from
// an empty database regardless of what ran before it.
func OpenDB(t *testing.T, initSchema func(*sql.DB) error) *sql.DB {
	t.Helper()
	t.Setenv("CERTHARBOR_ADMIN_PASSWORD", "IntegrationTest123!")
	conn, err := Connect()
	if err != nil {
		if Required() {
			t.Fatalf("integration DB not available and %s=1: %v", requiredEnv, err)
		}
		t.Skipf("integration DB not available (%v), skipping", err)
	}
	if err := initSchema(conn); err != nil {
		_ = conn.Close()
		t.Fatalf("init schema: %v", err)
	}
	t.Cleanup(func() {
		if err := truncateAll(conn); err != nil {
			t.Errorf("truncate: %v", err)
		}
		_ = conn.Close()
	})
	return conn
}

// Connect opens and pings the integration database without touching schema.
func Connect() (*sql.DB, error) {
	conn, err := sql.Open("postgres", DSN())
	if err != nil {
		return nil, err
	}
	if err := conn.Ping(); err != nil { //nolint:noctx // test helper
		_ = conn.Close()
		return nil, fmt.Errorf("db ping failed: %w", err)
	}
	return conn, nil
}

func truncateAll(conn *sql.DB) error {
	rows, err := conn.Query(`SELECT quote_ident(tablename) FROM pg_tables WHERE schemaname = 'public'`) //nolint:noctx // test cleanup
	if err != nil {
		return err
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return err
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(tables) == 0 {
		return nil
	}
	_, err = conn.Exec(`TRUNCATE ` + strings.Join(tables, ", ") + ` RESTART IDENTITY CASCADE`) //nolint:noctx // test cleanup
	return err
}
