package handlers

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"certharbor/config"
	"certharbor/internal/testutil"
	"certharbor/internal/testutil/storefake"
	"certharbor/models"
	"certharbor/security"
)

func resetHandler(t *testing.T) (*Handler, *storefake.FakeStore, *testutil.FakeMailer) {
	t.Helper()
	h, st := identityHandler(&config.Config{PublicBaseURL: "https://certs.example.com", LocalLoginEnabled: true})
	u := addUser(st, 1, "alice", "viewer")
	u.Email = "alice@example.com"
	st.Notification = &models.NotificationSettings{SMTPEnabled: true, SMTPHost: "smtp.example.com", SMTPFrom: "ca@example.com"}
	m := &testutil.FakeMailer{}
	h.SetMailer(m)
	return h, st, m
}

// tokenFromMail extracts the raw token from the emailed link.
func tokenFromMail(t *testing.T, body string) string {
	t.Helper()
	i := strings.Index(body, "https://")
	if i < 0 {
		t.Fatalf("no link in %q", body)
	}
	link := strings.Fields(body[i:])[0]
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("token")
}

func TestPasswordReset_RequestValidateConfirmRoundTrip(t *testing.T) {
	h, st, m := resetHandler(t)
	r := reqFrom("203.0.113.7")

	h.RequestPasswordReset(r, "alice@example.com")
	sent := m.Sent()
	if len(sent) != 1 || sent[0].To[0] != "alice@example.com" {
		t.Fatalf("mail = %+v", sent)
	}
	wantAudit(t, st, "Password reset email sent")
	token := tokenFromMail(t, sent[0].Body)
	if token == "" || !strings.Contains(sent[0].Body, "https://certs.example.com/reset-password?token=") {
		t.Fatalf("link not built from configured origin: %q", sent[0].Body)
	}
	for _, rt := range st.ResetTokens {
		if rt.TokenHash == token {
			t.Fatal("raw token stored instead of its hash")
		}
	}

	// Validation must not consume the token.
	for i := 0; i < 2; i++ {
		if err := h.ValidatePasswordResetToken(token); err != nil {
			t.Fatalf("validate #%d: %v", i, err)
		}
	}
	if err := h.ValidatePasswordResetToken(""); !errors.Is(err, ErrPasswordResetTokenInvalid) {
		t.Fatalf("empty token: %v", err)
	}
	if err := h.ValidatePasswordResetToken("bogus"); !errors.Is(err, ErrPasswordResetTokenInvalid) {
		t.Fatalf("bogus token: %v", err)
	}

	if err := h.ConfirmPasswordReset(r, token, "weak"); !isValidation(err) {
		t.Fatalf("weak password: %v", err)
	}
	if err := h.ConfirmPasswordReset(r, token, "Fresh!Passw0rd"); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	if !security.VerifyPassword("Fresh!Passw0rd", st.Users[1].PasswordHash) {
		t.Fatal("password not replaced")
	}
	if !hasCall(st, "BumpSessionEpoch") {
		t.Fatal("existing sessions not revoked")
	}
	wantAudit(t, st, "Password reset completed")
	if err := h.ConfirmPasswordReset(r, token, "Fresh!Passw0rd"); !errors.Is(err, ErrPasswordResetTokenInvalid) {
		t.Fatalf("token reuse: %v", err)
	}
	if err := h.ValidatePasswordResetToken(token); !errors.Is(err, ErrPasswordResetTokenInvalid) {
		t.Fatalf("token still valid after use: %v", err)
	}
}

func TestPasswordReset_NewRequestInvalidatesPriorToken(t *testing.T) {
	h, _, m := resetHandler(t)
	r := reqFrom("203.0.113.7")
	h.RequestPasswordReset(r, "alice")
	h.RequestPasswordReset(r, "alice")
	sent := m.Sent()
	if len(sent) != 2 {
		t.Fatalf("mails = %d", len(sent))
	}
	first, second := tokenFromMail(t, sent[0].Body), tokenFromMail(t, sent[1].Body)
	if h.ValidatePasswordResetToken(first) == nil {
		t.Fatal("older token still valid")
	}
	if err := h.ValidatePasswordResetToken(second); err != nil {
		t.Fatalf("newest token: %v", err)
	}
}

func TestPasswordReset_RequestRefusalsAreAuditedAndSilent(t *testing.T) {
	cases := []struct {
		name  string
		setup func(h *Handler, st *storefake.FakeStore, m *testutil.FakeMailer)
		ident string
		audit string
	}{
		{"unknown account", func(*Handler, *storefake.FakeStore, *testutil.FakeMailer) {}, "ghost", "Password reset requested for unknown account"},
		{"inactive", func(_ *Handler, st *storefake.FakeStore, _ *testutil.FakeMailer) { st.Users[1].IsActive = false }, "alice", "Password reset requested for inactive account"},
		{"no email", func(_ *Handler, st *storefake.FakeStore, _ *testutil.FakeMailer) { st.Users[1].Email = "  " }, "alice", "Password reset requested but user has no email address"},
		{"smtp disabled", func(_ *Handler, st *storefake.FakeStore, _ *testutil.FakeMailer) { st.Notification.SMTPEnabled = false }, "alice", "Password reset requested but SMTP is not configured"},
		{"smtp no host", func(_ *Handler, st *storefake.FakeStore, _ *testutil.FakeMailer) { st.Notification.SMTPHost = "" }, "alice", "Password reset requested but SMTP is not configured"},
		{"settings error", func(_ *Handler, st *storefake.FakeStore, _ *testutil.FakeMailer) {
			st.FailOn("GetNotificationSettings", errBoom)
		}, "alice", "Password reset requested but SMTP is not configured"},
		{"token create fails", func(_ *Handler, st *storefake.FakeStore, _ *testutil.FakeMailer) {
			st.FailOn("CreatePasswordResetToken", errBoom)
		}, "alice", "Password reset token creation failed"},
		{"no public url", func(h *Handler, _ *storefake.FakeStore, _ *testutil.FakeMailer) { h.cfg.PublicBaseURL = "" }, "alice", "Password reset link not built: PUBLIC_BASE_URL is not configured; refusing to send a password reset link"},
		{"mail fails", func(_ *Handler, _ *storefake.FakeStore, m *testutil.FakeMailer) { m.Err = errBoom }, "alice", "Password reset email send failed: boom"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, st, m := resetHandler(t)
			tc.setup(h, st, m)
			h.RequestPasswordReset(reqFrom("203.0.113.7"), tc.ident)
			e := wantAudit(t, st, tc.audit)
			if e.Success {
				t.Fatal("a refusal must be audited as a failure")
			}
			if len(m.Sent()) != 0 {
				t.Fatal("mail was sent despite the refusal")
			}
		})
	}
}

func TestPasswordReset_ConfirmRefusals(t *testing.T) {
	h, st, m := resetHandler(t)
	r := reqFrom("203.0.113.7")
	h.RequestPasswordReset(r, "alice")
	token := tokenFromMail(t, m.Sent()[0].Body)

	st.Users[1].IsActive = false
	if err := h.ConfirmPasswordReset(r, token, "Fresh!Passw0rd"); !isValidation(err) {
		t.Fatalf("inactive account: %v", err)
	}
	st.Users[1].IsActive = true
	st.FailOn("UpdateUserPassword", errBoom)
	if err := h.ConfirmPasswordReset(r, token, "Fresh!Passw0rd"); !errors.Is(err, errBoom) {
		t.Fatalf("write failure: %v", err)
	}
	st.FailOn("UpdateUserPassword", nil)
	// A failed epoch bump is logged, not fatal: the password has changed.
	st.FailOn("BumpSessionEpoch", errBoom)
	if err := h.ConfirmPasswordReset(r, token, "Fresh!Passw0rd"); err != nil {
		t.Fatalf("epoch failure must not fail the reset: %v", err)
	}
	if err := h.ConfirmPasswordReset(r, "never-issued", "Fresh!Passw0rd"); !errors.Is(err, ErrPasswordResetTokenInvalid) {
		t.Fatalf("unknown token: %v", err)
	}
}

func TestPasswordResetAllowed_SlidingWindowOnRealClock(t *testing.T) {
	ip := uniqueIP(t)
	for i := 0; i < passwordResetLimitCount; i++ {
		if !passwordResetAllowed(ip) {
			t.Fatalf("attempt %d refused under the limit", i)
		}
	}
	if passwordResetAllowed(ip) {
		t.Fatal("limit not enforced")
	}
}

func TestResetLink_RejectsRelativeAndOpaqueBases(t *testing.T) {
	for _, base := range []string{"ftp://x.example", "/relative", "https://", "%zz"} {
		if _, err := resetLink(base, "t"); err == nil {
			t.Errorf("base %q accepted", base)
		}
	}
}

// ---- SMTP transport ----

// smtpSink is a minimal SMTP server that records one message.
type smtpSink struct {
	ln       net.Listener
	mu       sync.Mutex
	data     string
	rcpt     string
	startTLS bool
}

func newSMTPSink(t *testing.T, advertiseSTARTTLS bool) *smtpSink {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &smtpSink{ln: ln, startTLS: advertiseSTARTTLS}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *smtpSink) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

func (s *smtpSink) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	br := bufio.NewReader(c)
	w := func(l string) { _, _ = c.Write([]byte(l + "\r\n")) }
	w("220 sink ready")
	var body strings.Builder
	inData := false
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if inData {
			if line == "." {
				inData = false
				s.mu.Lock()
				s.data = body.String()
				s.mu.Unlock()
				w("250 queued")
				continue
			}
			body.WriteString(line + "\n")
			continue
		}
		switch cmd := strings.ToUpper(line); {
		case strings.HasPrefix(cmd, "EHLO"):
			if s.startTLS {
				w("250-sink\r\n250 STARTTLS")
			} else {
				w("250 sink")
			}
		case strings.HasPrefix(cmd, "MAIL"):
			w("250 ok")
		case strings.HasPrefix(cmd, "RCPT"):
			s.mu.Lock()
			s.rcpt = line
			s.mu.Unlock()
			w("250 ok")
		case cmd == "DATA":
			inData = true
			w("354 go")
		case cmd == "QUIT":
			w("221 bye")
			return
		default:
			w("250 ok")
		}
	}
}

func TestSMTPMailer_DeliversOverPlainConnection(t *testing.T) {
	sink := newSMTPSink(t, false)
	m := &smtpMailer{host: "127.0.0.1", port: sink.port(), security: "none", from: "CA <ca@example.com>"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.Send(ctx, []string{"User <u@example.com>"}, "Hello", "body text"); err != nil {
		t.Fatalf("send: %v", err)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if !strings.Contains(sink.rcpt, "<u@example.com>") {
		t.Fatalf("rcpt = %q", sink.rcpt)
	}
	for _, want := range []string{"From: ca@example.com", "To: u@example.com", "Subject: Hello", "body text"} {
		if !strings.Contains(sink.data, want) {
			t.Fatalf("message missing %q:\n%s", want, sink.data)
		}
	}
}

func TestSMTPMailer_Refusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	m := &smtpMailer{host: "127.0.0.1", port: 1, from: "ca@example.com"}
	if err := m.Send(ctx, []string{"a@example.com", "b@example.com"}, "s", "b"); err == nil || !strings.Contains(err.Error(), "exactly one recipient") {
		t.Fatalf("two recipients: %v", err)
	}
	if err := m.Send(ctx, []string{"a@example.com"}, "s", "b"); err == nil {
		t.Fatal("dial to a closed port must fail")
	}

	sink := newSMTPSink(t, false)
	m = &smtpMailer{host: "127.0.0.1", port: sink.port(), security: "starttls", from: "ca@example.com"}
	if err := m.Send(ctx, []string{"a@example.com"}, "s", "b"); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("server without STARTTLS must be refused in starttls mode: %v", err)
	}
	m = &smtpMailer{host: "127.0.0.1", port: sink.port(), security: "tls", from: "ca@example.com"}
	if err := m.Send(ctx, []string{"a@example.com"}, "s", "b"); err == nil {
		t.Fatal("implicit TLS against a plaintext server must fail the handshake")
	}
}

func TestSendResetMail_FallsBackToSMTPSettings(t *testing.T) {
	sink := newSMTPSink(t, false)
	h, _ := identityHandler(nil)
	settings := &models.NotificationSettings{SMTPHost: "127.0.0.1", SMTPPort: sink.port(), SMTPSecurity: "none", SMTPFrom: "ca@example.com"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := h.sendResetMail(ctx, settings, "u@example.com", "https://x/reset-password?token=abc"); err != nil {
		t.Fatalf("send: %v", err)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	mustContain(t, sink.data, "token=abc")
	mustContain(t, sink.data, "Subject: Certharbor, Password Reset")
}
