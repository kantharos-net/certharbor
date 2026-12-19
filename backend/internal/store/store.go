// Package store defines the narrow, per-domain data-access interfaces the
// HTTP handlers depend on, plus the one adapter (DB) that implements all of
// them over certharbor/db. It lives outside package handlers so that
// internal/testutil can implement the interfaces without importing handlers
// (handlers' own tests import testutil, which would otherwise be a cycle).
//
// Method names and parameters mirror the certharbor/db functions with the
// *sql.DB argument removed, so migrating a call site is mechanical.
package store

import (
	"context"
	"time"

	"certharbor/db"
	"certharbor/models"
)

// UserStore covers user accounts, MFA material and temporary users.
type UserStore interface {
	GetUserByID(id int) (*models.User, error)
	GetUserByUsername(username string) (*models.User, error)
	GetUserByLoginOrEmail(identifier string) (*models.User, error)
	GetAllUsers() ([]*models.User, error)
	CreateUser(username, passwordHash, role string) error
	UpdateUserRole(id int, role string) error
	UpdateUserActive(id int, active bool) error
	UpdateUserPassword(id int, hash string) error
	UpdateUserInfo(id int, displayName, email string) error
	UpdateUserTheme(id int, theme string) error
	DeleteUser(id int) error
	BumpSessionEpoch(id int) error
	UpsertOIDCUser(username, displayName, role string, syncRole bool) (*models.User, error)
	UpdateUserTOTPPending(id int, secret string) error
	EnableUserTOTP(id int, secret string) error
	DisableUserTOTP(id int) error
	GetTOTPLastStep(ctx context.Context, userID int) (int64, error)
	SetTOTPLastStep(ctx context.Context, userID int, step int64) error
	ReplaceRecoveryCodes(userID int, hashes []string) error
	GetUnusedRecoveryCodes(userID int) (map[int]string, error)
	UseRecoveryCode(codeID int) error
	CreateTempUser(username, passwordHash, role string, expiresAt time.Time, note string) (int, error)
	ListTempUsers() ([]db.TempUserRow, error)
	DeleteTempUser(id int) (bool, error)
}

// PasswordResetStore covers the password-reset token lifecycle.
type PasswordResetStore interface {
	CreatePasswordResetToken(userID int, tokenHash, requestIP string, expiresAt time.Time) error
	InvalidatePasswordResetTokens(userID int) error
	GetValidPasswordResetToken(tokenHash string) (*models.PasswordResetToken, error)
	MarkPasswordResetTokenUsed(id int) error
}

// CertStore covers step-ca issued certificates.
type CertStore interface {
	GetCerts(statusFilter string) ([]*models.Certificate, error)
	GetCert(id int) (*models.Certificate, error)
	GetCertByName(name string) (*models.Certificate, error)
	GetCertBySerial(serial string) (*models.Certificate, error)
	InsertCert(c *models.Certificate) error
	UpdateCertStatus(id int, status string) error
}

// AuditStore covers the auth log and certificate history.
type AuditStore interface {
	LogAuth(username, ip string, success bool, reason string) error
	GetAuthLogs(search, filter string, page, limit int) ([]*models.AuthLog, int, error)
	GetFailCount(username string, since time.Time) int
	InsertHistory(action, certName, domain, details, username, role string) error
	GetHistory(actions []string, cert string, page, limit int) ([]*models.CertHistory, int, error)
}

// ACMEStore covers ACME certificates, settings and logs.
type ACMEStore interface {
	GetACMECerts(ctx context.Context) ([]*models.ACMECertificate, error)
	GetACMECert(ctx context.Context, id int) (*models.ACMECertificate, error)
	GetACMECertsForRenewal(ctx context.Context) ([]*models.ACMECertificate, error)
	CreateACMECert(ctx context.Context, domain, email, provider string, autoRenew bool) (int, error)
	UpdateACMECertStatus(ctx context.Context, id int, status, lastError string) error
	UpdateACMECertPaths(ctx context.Context, id int, certPath, keyPath string, issuedAt, expiresAt *time.Time) error
	UpdateACMECertAutoRenew(ctx context.Context, id int, autoRenew bool) error
	DeleteACMECert(ctx context.Context, id int) error
	ACMECertExists(ctx context.Context, domain string) bool
	GetACMESettings(ctx context.Context) (*models.ACMESettings, error)
	SaveACMESettings(ctx context.Context, s *models.ACMESettings) error
	AddACMELog(ctx context.Context, domain, action, message string)
	ListACMELogsPaged(ctx context.Context, domain string, page, pageSize int) ([]*models.ACMELog, int, error)
}

// NotificationStore covers notification settings and the delivery log.
type NotificationStore interface {
	GetNotificationSettings(ctx context.Context) (*models.NotificationSettings, error)
	SaveNotificationSettings(ctx context.Context, s *models.NotificationSettings) error
	AddNotificationLog(ctx context.Context, l *models.NotificationLog) error
	NotificationEventExists(ctx context.Context, eventKey string) bool
}

// HealthStore covers liveness probing of the backing database.
type HealthStore interface {
	Ping(ctx context.Context) error
}

// Store is every per-domain interface together. Handlers hold a Store; code
// that needs one slice of it should accept the narrower interface.
type Store interface {
	UserStore
	PasswordResetStore
	CertStore
	AuditStore
	ACMEStore
	NotificationStore
	HealthStore
}
