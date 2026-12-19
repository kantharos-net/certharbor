package middleware

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/sessions"
)

func TestLoggerCarriesRequestID(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	ctx := context.WithValue(context.Background(), ctxKeyRequestID, "abc-123")
	Logger(ctx).Info("with id")
	if !strings.Contains(buf.String(), "request_id=abc-123") {
		t.Fatalf("log line lacks request id: %q", buf.String())
	}

	buf.Reset()
	Logger(context.Background()).Info("without id")
	if strings.Contains(buf.String(), "request_id") {
		t.Fatalf("log line has request id without one in context: %q", buf.String())
	}
}

func TestStatusRecorderCapturesStatusAndForwardsBytes(t *testing.T) {
	inner := httptest.NewRecorder()
	rec := &statusRecorder{ResponseWriter: inner}
	n, err := rec.Write([]byte("hello"))
	if err != nil || n != 5 {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if rec.status != http.StatusOK {
		t.Fatalf("implicit status = %d, want 200", rec.status)
	}
	if inner.Body.String() != "hello" {
		t.Fatalf("body = %q", inner.Body.String())
	}
	if rec.Unwrap() != http.ResponseWriter(inner) {
		t.Fatal("Unwrap did not return the inner writer")
	}
}

func TestStatusRecorderKeepsFirstExplicitStatus(t *testing.T) {
	inner := httptest.NewRecorder()
	rec := &statusRecorder{ResponseWriter: inner}
	rec.WriteHeader(http.StatusTeapot)
	_, _ = rec.Write([]byte("x"))
	if rec.status != http.StatusTeapot {
		t.Fatalf("status = %d, want 418", rec.status)
	}
}

func TestRoleFromRoundTripsUserSetByWithUser(t *testing.T) {
	ctx := WithUser(context.Background(), activeUser(1, "manager"))
	role, ok := RoleFrom(ctx)
	if !ok || role != "manager" {
		t.Fatalf("RoleFrom = %q, %v", role, ok)
	}
	if role, ok := RoleFrom(context.Background()); ok || role != "" {
		t.Fatalf("RoleFrom on empty ctx = %q, %v", role, ok)
	}
}

func TestRoleAllows(t *testing.T) {
	cases := []struct {
		have, want string
		allowed    bool
	}{
		{"admin", "viewer", true},
		{"manager", "manager", true},
		{"viewer", "manager", false},
		{"nobody", "viewer", false},
		{"admin", "typo", false},
	}
	for _, c := range cases {
		if got := RoleAllows(c.have, c.want); got != c.allowed {
			t.Errorf("RoleAllows(%q,%q) = %v, want %v", c.have, c.want, got, c.allowed)
		}
	}
}

func TestCookieNamesFollowSecurePrefix(t *testing.T) {
	plain := sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef"))
	plain.Options.Secure = false
	secure := sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef"))
	secure.Options.Secure = true

	if got := CSRFCookieName(plain); got != "certharbor-csrf" {
		t.Errorf("plain csrf = %q", got)
	}
	if got := CSRFCookieName(secure); got != "__Host-certharbor-csrf" {
		t.Errorf("secure csrf = %q", got)
	}
	if got := OIDCCookieName(plain); got != "certharbor-oidc" {
		t.Errorf("plain oidc = %q", got)
	}
	if got := OIDCCookieName(secure); got != "__Host-certharbor-oidc" {
		t.Errorf("secure oidc = %q", got)
	}
	if got := SessionCookieName(secure); got != "__Host-certharbor" {
		t.Errorf("secure session = %q", got)
	}
	if got := CookieName("x", false); got != "x" {
		t.Errorf("CookieName plain = %q", got)
	}
}

func TestSameIPs(t *testing.T) {
	a := []net.IP{net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2")}
	same := []net.IP{net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2")}
	diff := []net.IP{net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.3")}
	if !sameIPs(a, same) {
		t.Error("equal lists reported different")
	}
	if sameIPs(a, diff) {
		t.Error("different lists reported same")
	}
	if sameIPs(a, a[:1]) {
		t.Error("different lengths reported same")
	}
}
