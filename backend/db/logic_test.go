package db

import (
	"testing"
	"time"
)

func TestValidRole_AcceptsOnlyTheAllowlist(t *testing.T) {
	cases := map[string]bool{
		"viewer":  true,
		"manager": true,
		"admin":   true,
		"":        false,
		"Admin":   false,
		"root":    false,
		"admin\n": false,
	}
	for role, want := range cases {
		if got := ValidRole(role); got != want {
			t.Errorf("ValidRole(%q) = %v, want %v", role, got, want)
		}
	}
}

func TestNullableTime_ZeroBecomesNull(t *testing.T) {
	if got := nullableTime(time.Time{}); got.Valid {
		t.Errorf("zero time should map to NULL, got %+v", got)
	}
	now := time.Now()
	got := nullableTime(now)
	if !got.Valid || !got.Time.Equal(now) {
		t.Errorf("non-zero time should be preserved, got %+v", got)
	}
}

func TestResolveAdminPassword_ReturnsConfiguredValue(t *testing.T) {
	pw, err := resolveAdminPassword(func(k string) string {
		if k != "CERTHARBOR_ADMIN_PASSWORD" {
			t.Errorf("unexpected env key %q", k)
		}
		return "s3cret-value"
	})
	if err != nil || pw != "s3cret-value" {
		t.Errorf("got (%q, %v), want (s3cret-value, nil)", pw, err)
	}
}
