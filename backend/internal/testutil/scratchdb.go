//go:build integration

package testutil

import (
	"database/sql"
	"fmt"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var scratchSeq atomic.Int64

// ScratchDB creates an empty, uniquely named database on the integration
// server and drops it when the test ends. It returns the connection and its
// DSN. The schema is not initialised, so tests can start from nothing or load
// a frozen snapshot. The integration role needs CREATEDB (the CI and local
// containers use the superuser). A missing server skips, or fails under
// CERTHARBOR_INTEGRATION_REQUIRED=1.
func ScratchDB(t *testing.T) (*sql.DB, string) {
	t.Helper()
	admin, err := Connect()
	if err != nil {
		if Required() {
			t.Fatalf("integration DB not available and %s=1: %v", requiredEnv, err)
		}
		t.Skipf("integration DB not available (%v), skipping", err)
	}
	name := fmt.Sprintf("scratch_%d_%d", time.Now().UnixNano(), scratchSeq.Add(1))
	if _, err := admin.Exec(`CREATE DATABASE ` + name); err != nil { //nolint:noctx // test helper
		_ = admin.Close()
		t.Fatalf("create scratch database: %v", err)
	}
	u, err := url.Parse(DSN())
	if err != nil {
		_ = admin.Close()
		t.Fatalf("parse %s: %v", dsnEnv, err)
	}
	u.Path = "/" + name
	dsn := u.String()
	conn, err := sql.Open("postgres", dsn)
	if err != nil {
		_ = admin.Close()
		t.Fatalf("open scratch database: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		if _, err := admin.Exec(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`); err != nil { //nolint:noctx // test cleanup
			t.Errorf("drop scratch database %s: %v", strings.TrimSpace(name), err)
		}
		_ = admin.Close()
	})
	return conn, dsn
}
