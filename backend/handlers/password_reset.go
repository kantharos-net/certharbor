package handlers

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strings"
	"sync"
	"time"

	"certharbor/models"
	"certharbor/security"
)

const (
	passwordResetTTL         = 30 * time.Minute
	passwordResetLimitCount  = 3
	passwordResetLimitWindow = 15 * time.Minute
)

// passwordResetRL is a dedicated per-IP sliding-window rate limiter for the
// /forgot-password endpoint (3 requests / 15 min), separate from the login RL.
var passwordResetRL = struct { //nolint:gochecknoglobals // package-level singleton mirrors security.RL pattern
	sync.Mutex
	attempts map[string][]time.Time
}{attempts: make(map[string][]time.Time)}

// ErrPasswordResetTokenInvalid reports that a submitted password-reset token
// does not correspond to a valid, unexpired, unused record. It is returned by
// both ValidatePasswordResetToken's API-facing error form and
// ConfirmPasswordReset, so POST /api/v1/password-reset/validate and
// /confirm (Section 8 Phase 8) can map it to the same problem type without
// each reimplementing the lookup.
var ErrPasswordResetTokenInvalid = errors.New("handlers: password reset token is invalid or has expired")

// RequestPasswordReset is the data half of POST /api/v1/password-reset/requests
// (Section 8 Phase 8, replacing the template's POST /forgot-password). It
// performs the identical lookup-and-send sequence ForgotPasswordPost does,
// minus CSRF and rendering, and deliberately returns nothing: the caller
// (api.requestPasswordReset) always answers 202 with the same body whether or
// not an account was found, so there is no result here to branch on and no
// early-return-before-202 path to regress into one (no-enumeration via
// status code or response shape, Section 8 Phase 8's stated invariant).
func (h *Handler) RequestPasswordReset(r *http.Request, identifier string) {
	ip := clientIP(r)

	user, err := h.dataStore().GetUserByLoginOrEmail(identifier)
	if err != nil || user == nil {
		_ = h.dataStore().LogAuth(identifier, ip, false, "Password reset requested for unknown account")
		return
	}
	if !user.IsActive {
		_ = h.dataStore().LogAuth(user.Username, ip, false, "Password reset requested for inactive account")
		return
	}
	if strings.TrimSpace(user.Email) == "" {
		_ = h.dataStore().LogAuth(user.Username, ip, false, "Password reset requested but user has no email address")
		return
	}

	settings, err := h.dataStore().GetNotificationSettings(r.Context())
	if err != nil || !settings.SMTPEnabled || strings.TrimSpace(settings.SMTPHost) == "" || strings.TrimSpace(settings.SMTPFrom) == "" {
		_ = h.dataStore().LogAuth(user.Username, ip, false, "Password reset requested but SMTP is not configured")
		return
	}

	rawToken := security.GenerateToken()
	tokenHash := passwordResetTokenHash(rawToken)
	_ = h.dataStore().InvalidatePasswordResetTokens(user.ID) // invalidate any prior tokens
	if err := h.dataStore().CreatePasswordResetToken(user.ID, tokenHash, ip, h.now().Add(passwordResetTTL)); err != nil {
		_ = h.dataStore().LogAuth(user.Username, ip, false, "Password reset token creation failed")
		return
	}

	link, err := resetLink(h.cfg.PublicBaseURL, rawToken)
	if err != nil {
		slog.Error("password reset link could not be built", "user", user.Username, "err", err)
		_ = h.dataStore().LogAuth(user.Username, ip, false, "Password reset link not built: "+err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := h.sendResetMail(ctx, settings, user.Email, link); err != nil {
		slog.Error("password reset email failed", "user", user.Username, "err", err)
		_ = h.dataStore().LogAuth(user.Username, ip, false, "Password reset email send failed: "+err.Error())
		return
	}
	_ = h.dataStore().LogAuth(user.Username, ip, true, "Password reset email sent")
}

// ValidatePasswordResetToken is the data half of POST
// /api/v1/password-reset/validate (Section 8 Phase 8). It validates without
// consuming the token, matching passwordResetTokenOK/ResetPasswordGet's
// existing behaviour: a link scanner or mail-client prefetcher hitting this
// operation must not burn the token before the real recipient opens it.
func (h *Handler) ValidatePasswordResetToken(token string) error {
	if !h.passwordResetTokenOK(token) {
		return ErrPasswordResetTokenInvalid
	}
	return nil
}

// ConfirmPasswordReset is the data half of POST /api/v1/password-reset/confirm
// (Section 8 Phase 8, replacing the template's POST /reset-password). It
// validates the token, the new password, consumes the token (single-use) and
// bumps the user's session epoch so every session predating the reset dies
// (V8), the same sequence ResetPasswordPost performs today.
func (h *Handler) ConfirmPasswordReset(r *http.Request, token, newPassword string) error {
	resetToken, err := h.dataStore().GetValidPasswordResetToken(passwordResetTokenHash(token))
	if err != nil || resetToken == nil {
		return ErrPasswordResetTokenInvalid
	}

	if ok, msg := security.ValidatePassword(newPassword); !ok {
		return NewValidationError(msg)
	}

	user, err := h.dataStore().GetUserByID(resetToken.UserID)
	if err != nil || user == nil || !user.IsActive {
		return NewValidationError("Account is not available. Please contact an administrator.")
	}

	if err := h.dataStore().UpdateUserPassword(user.ID, security.HashPassword(newPassword)); err != nil {
		return err
	}

	// A reset is the recovery path for a compromised account, so every session
	// predating it dies (V8).
	if err := h.dataStore().BumpSessionEpoch(user.ID); err != nil {
		slog.Error("bumping session epoch after password reset failed", "user_id", user.ID, "err", err)
	}

	// Invalidate on use: mark this token used AND invalidate any others for the user.
	_ = h.dataStore().MarkPasswordResetTokenUsed(resetToken.ID)
	_ = h.dataStore().InvalidatePasswordResetTokens(user.ID)
	_ = h.dataStore().LogAuth(user.Username, clientIP(r), true, "Password reset completed")

	return nil
}

// passwordResetTokenOK validates that a raw token corresponds to a valid,
// unexpired, unused DB record.
func (h *Handler) passwordResetTokenOK(token string) bool {
	if token == "" {
		return false
	}
	t, err := h.dataStore().GetValidPasswordResetToken(passwordResetTokenHash(token))
	return err == nil && t != nil
}

// passwordResetTokenHash returns the hex-encoded SHA-256 of a raw token.
// Only the hash is stored in the database; the raw token travels only in the
// emailed link and the URL query string.
func passwordResetTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// passwordResetAllowed returns true if ip has not exceeded the rate limit and
// records the attempt. It uses a dedicated sliding-window limiter (3 / 15 min)
// to avoid interfering with the login rate limiter.
func passwordResetAllowed(ip string) bool {
	passwordResetRL.Lock()
	defer passwordResetRL.Unlock()
	now := time.Now()
	var fresh []time.Time
	for _, t := range passwordResetRL.attempts[ip] {
		if now.Sub(t) < passwordResetLimitWindow {
			fresh = append(fresh, t)
		}
	}
	if len(fresh) >= passwordResetLimitCount {
		passwordResetRL.attempts[ip] = fresh
		return false
	}
	fresh = append(fresh, now)
	passwordResetRL.attempts[ip] = fresh
	return true
}

// absoluteURL constructs a fully-qualified URL for the given path, honouring
// X-Forwarded-Proto and the presence of TLS on the connection.
// resetLink builds the password-reset URL from the configured public origin.
//
// It deliberately takes no *http.Request.  Deriving the origin from r.Host and
// X-Forwarded-Proto let an unauthenticated caller poison those headers and have
// the victim emailed a valid token pointing at the attacker's domain, so the
// origin must come from configuration only.  An unset PUBLIC_BASE_URL fails the
// send rather than falling back to the request.
func resetLink(base, rawToken string) (string, error) {
	if base == "" {
		return "", fmt.Errorf("PUBLIC_BASE_URL is not configured; refusing to send a password reset link")
	}
	u, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("PUBLIC_BASE_URL %q is not a valid URL: %w", base, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("PUBLIC_BASE_URL %q must be an absolute http or https origin", base)
	}
	origin := u.Scheme + "://" + u.Host
	return origin + "/reset-password?token=" + url.QueryEscape(rawToken), nil
}

// Mailer sends one plain-text email. It is the seam between the handlers and
// the SMTP transport so tests can assert on outgoing mail without a server.
type Mailer interface {
	Send(ctx context.Context, to []string, subject, body string) error
}

// SetMailer replaces the SMTP transport. Tests are the only caller.
func (h *Handler) SetMailer(m Mailer) { h.mailer = m }

// sendResetMail delivers the reset link through the injected Mailer when one
// is set, otherwise over SMTP using the stored notification settings.
func (h *Handler) sendResetMail(ctx context.Context, settings *models.NotificationSettings, to, link string) error {
	if h.mailer != nil {
		subject, body := passwordResetMessage(link)
		return h.mailer.Send(ctx, []string{to}, subject, body)
	}
	return sendPasswordResetMail(
		ctx,
		settings.SMTPHost, settings.SMTPPort, settings.SMTPSecurity,
		settings.SMTPUsername, settings.SMTPPassword,
		settings.SMTPFrom, to, link,
	)
}

// passwordResetMessage is the subject and body of the reset email.
func passwordResetMessage(link string) (subject, body string) {
	subject = "Certharbor, Password Reset"
	body = fmt.Sprintf(
		"A password reset was requested for your Certharbor account.\r\n\r\n"+
			"Open this link within 30 minutes to set a new password:\r\n%s\r\n\r\n"+
			"If you did not request this, you can safely ignore this email.\r\n",
		link,
	)
	return subject, body
}

// sendPasswordResetMail delivers a password-reset email through smtpMailer.
func sendPasswordResetMail(
	ctx context.Context,
	host string, port int, securityMode,
	username, password,
	from, to, link string,
) error {
	subject, body := passwordResetMessage(link)
	m := &smtpMailer{host: host, port: port, security: securityMode, username: username, password: password, from: from}
	return m.Send(ctx, []string{to}, subject, body)
}

// smtpMailer is the default Mailer. It dials the configured SMTP server using
// the configured security mode. TLS >= 1.2 is enforced for all encrypted
// modes, and the connection is always made via DialContext so the caller's
// timeout is honoured.
type smtpMailer struct {
	host     string
	port     int
	security string
	username string
	password string
	from     string
}

// Send delivers one plain-text message to a single recipient.
func (m *smtpMailer) Send(ctx context.Context, recipients []string, subject, body string) error {
	if len(recipients) != 1 {
		return fmt.Errorf("smtp: exactly one recipient is supported, got %d", len(recipients))
	}
	host, port, securityMode, username, password := m.host, m.port, m.security, m.username, m.password
	from, to := m.from, recipients[0]
	if port <= 0 {
		port = 587
	}
	addr := fmt.Sprintf("%s:%d", host, port)

	// Headers are concatenated below, so a bare CR/LF in either address would
	// inject arbitrary headers.  ParseAddress rejects those.
	fromAddr, err := mail.ParseAddress(from)
	if err != nil {
		return fmt.Errorf("invalid sender address: %w", err)
	}
	toAddr, err := mail.ParseAddress(to)
	if err != nil {
		return fmt.Errorf("invalid recipient address: %w", err)
	}
	from, to = fromAddr.Address, toAddr.Address

	msg := []byte(
		"From: " + from + "\r\n" +
			"To: " + to + "\r\n" +
			"Subject: " + subject + "\r\n" +
			"MIME-Version: 1.0\r\n" +
			"Content-Type: text/plain; charset=utf-8\r\n" +
			"\r\n" + body,
	)

	var auth smtp.Auth
	if username != "" {
		auth = smtp.PlainAuth("", username, password, host)
	}

	mode := strings.ToLower(strings.TrimSpace(securityMode))
	if mode == "" {
		mode = "starttls"
	}

	dialer := &net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	if mode == "tls" {
		// Implicit TLS: wrap the raw connection before the SMTP handshake.
		tlsCfg := &tls.Config{ //nolint:gosec // MinVersion explicitly set to TLS 1.2 below
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		}
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return err
		}
		return sendSMTPOverConn(tlsConn, host, from, []string{to}, msg, auth)
	}

	// Plain or STARTTLS: begin an unencrypted SMTP session first.
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()

	if mode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return fmt.Errorf("smtp: server does not advertise STARTTLS")
		}
		tlsCfg := &tls.Config{ //nolint:gosec // MinVersion explicitly set to TLS 1.2 below
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			return err
		}
	}

	if auth != nil {
		if err := client.Auth(auth); err != nil {
			return err
		}
	}
	if err := client.Mail(from); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil { //nolint:gosec // G707: 'to' is the user's stored email address from the DB, not direct user input at this call site
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return client.Quit()
}

// sendSMTPOverConn sends a pre-formatted SMTP message over an already-wrapped
// (TLS) net.Conn. Used by the implicit-TLS ("tls") security mode.
func sendSMTPOverConn(conn net.Conn, host, from string, to []string, msg []byte, auth smtp.Auth) error {
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	if auth != nil {
		if err := client.Auth(auth); err != nil {
			return err
		}
	}
	if err := client.Mail(from); err != nil {
		return err
	}
	for _, rcpt := range to {
		if err := client.Rcpt(rcpt); err != nil { //nolint:gosec // G707: 'rcpt' originates from DB-stored user email, not direct user input
			return err
		}
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return client.Quit()
}
