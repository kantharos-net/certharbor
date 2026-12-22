package api

import (
	"net/http"
	"testing"
)

// TestDefaultStatus_PerOperation pins every registered operation's success
// status against an explicit map. An operation absent from the map must be a
// plain 200, so adding a 201 or 204 operation without updating this table
// fails the build; changing a status changes openapi.json and the clients.
func TestDefaultStatus_PerOperation(t *testing.T) {
	want := map[string]int{
		"createACMECertificate":   http.StatusCreated,
		"createBackup":            http.StatusCreated,
		"createCertificate":       http.StatusCreated,
		"createTemporaryUser":     http.StatusCreated,
		"createUser":              http.StatusCreated,
		"importCertificateUpload": http.StatusCreated,
		"startMfaEnrollment":      http.StatusCreated,
		"requestPasswordReset":    http.StatusAccepted,
		"deleteACMECertificate":   http.StatusNoContent,
		"deleteIPBlock":           http.StatusNoContent,
		"deleteSession":           http.StatusNoContent,
		"deleteTemporaryUser":     http.StatusNoContent,
		"deleteUser":              http.StatusNoContent,
		"changePassword":          http.StatusNoContent,
		"confirmPasswordReset":    http.StatusNoContent,
		"disableMfa":              http.StatusNoContent,
		"testNotifications":       http.StatusNoContent,
		"validatePasswordReset":   http.StatusNoContent,
	}

	seen := map[string]bool{}
	for path, item := range NewForSpec().OpenAPI().Paths {
		for method, op := range operationsOf(item) {
			got := op.DefaultStatus
			if got == 0 {
				got = http.StatusOK
			}
			expected, listed := want[op.OperationID]
			if !listed {
				expected = http.StatusOK
			}
			seen[op.OperationID] = true
			if got != expected {
				t.Errorf("%s %s (%s): DefaultStatus = %d, want %d", method, path, op.OperationID, got, expected)
			}
		}
	}
	for id := range want {
		if !seen[id] {
			t.Errorf("table lists %s, which is not a registered operation", id)
		}
	}
}
