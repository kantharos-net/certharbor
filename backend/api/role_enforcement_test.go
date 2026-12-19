package api_test

import (
	"bufio"
	"net/http"
	"os"
	"strings"
	"testing"

	appmw "certharbor/middleware"
)

type roleRow struct{ method, path, auth, role string }

// readRoleRows parses testdata/roles.golden down to the four columns the
// runtime check needs. TestRoleMatrix already proves the file matches the
// registered metadata; this test proves the middleware chain enforces it.
func readRoleRows(t *testing.T) []roleRow {
	t.Helper()
	f, err := os.Open("../testdata/roles.golden") //nolint:gosec // G304: a committed path constant
	if err != nil {
		t.Fatalf("open roles.golden: %v", err)
	}
	defer f.Close() //nolint:errcheck // read-only

	var rows []roleRow
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 8 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		row := roleRow{method: fields[0], path: fields[1]}
		for _, kv := range fields[2:] {
			switch {
			case strings.HasPrefix(kv, "auth="):
				row.auth = strings.TrimPrefix(kv, "auth=")
			case strings.HasPrefix(kv, "role="):
				row.role = strings.TrimPrefix(kv, "role=")
			}
		}
		rows = append(rows, row)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read roles.golden: %v", err)
	}
	if len(rows) < 60 {
		t.Fatalf("parsed %d golden rows, want at least 60: the parser has drifted from the file format", len(rows))
	}
	return rows
}

// roleBelow returns the highest role strictly under role, or "" for viewer.
func roleBelow(role string) string {
	best, bestLevel := "", 0
	for name, level := range appmw.RoleLevels {
		if level < appmw.RoleLevels[role] && level > bestLevel {
			best, bestLevel = name, level
		}
	}
	return best
}

// concretePath fills every {param} with 1 so the request reaches the gate.
func concretePath(path string) string {
	for {
		start := strings.Index(path, "{")
		if start < 0 {
			return path
		}
		end := strings.Index(path[start:], "}")
		path = path[:start] + "1" + path[start+end+1:]
	}
}

// TestRoleEnforcement_FollowsGolden drives every role-gated golden row
// through Mount: no session is 401, a session one role below is 403, and the
// required role clears both gates. Whatever the handler then answers (200,
// 404, 422, 500 from the fake) is not this test's business.
func TestRoleEnforcement_FollowsGolden(t *testing.T) {
	srv := newStoreServer(t)
	clients := map[string]*http.Client{}
	for role := range appmw.RoleLevels {
		clients[role] = srv.clientFor(t, role)
	}
	anon := newClient(t)

	for _, row := range readRoleRows(t) {
		if row.auth != "required" {
			continue
		}
		path := concretePath(row.path)
		name := row.method + " " + row.path

		t.Run("anonymous "+name, func(t *testing.T) {
			if got := srv.send(t, anon, row.method, path, "").StatusCode; got != http.StatusUnauthorized { //nolint:bodyclose // closed via t.Cleanup inside doRequest
				t.Errorf("status = %d, want 401", got)
			}
		})
		if below := roleBelow(row.role); below != "" {
			t.Run(below+" on "+name, func(t *testing.T) {
				if got := srv.send(t, clients[below], row.method, path, "").StatusCode; got != http.StatusForbidden { //nolint:bodyclose // closed via t.Cleanup inside doRequest
					t.Errorf("status = %d, want 403", got)
				}
			})
		}
		t.Run(row.role+" on "+name, func(t *testing.T) {
			got := srv.send(t, clients[row.role], row.method, path, "").StatusCode //nolint:bodyclose // closed via t.Cleanup inside doRequest
			if got == http.StatusUnauthorized || got == http.StatusForbidden {
				t.Errorf("status = %d, want the role to clear both gates", got)
			}
		})
	}
}

// TestRoleEnforcement_PublicRowsNeedNoSession checks the other side of the
// table: a public or optional operation never answers 401 or 403 to an
// anonymous caller.
func TestRoleEnforcement_PublicRowsNeedNoSession(t *testing.T) {
	srv := newStoreServer(t)
	anon := newClient(t)

	for _, row := range readRoleRows(t) {
		if row.auth == "required" {
			continue
		}
		t.Run(row.method+" "+row.path, func(t *testing.T) {
			got := srv.send(t, anon, row.method, concretePath(row.path), "").StatusCode //nolint:bodyclose // closed via t.Cleanup inside doRequest
			if got == http.StatusUnauthorized {
				t.Errorf("status = 401, want no session requirement for auth=%s", row.auth)
			}
			// Unsafe public POSTs are refused by the CSRF gate without a token; only a safe method proves there is no role gate.
			if got == http.StatusForbidden && (row.method == http.MethodGet || row.method == http.MethodHead) {
				t.Errorf("status = 403 on a safe method, want no role gate for auth=%s", row.auth)
			}
		})
	}
}
