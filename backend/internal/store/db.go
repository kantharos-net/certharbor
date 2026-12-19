package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	appdb "certharbor/db"
	"certharbor/models"
)

// DB is the production Store: a thin forwarding adapter over certharbor/db.
type DB struct{ db *sql.DB }

var _ Store = DB{}

// NewDB wraps d. A nil d is allowed (NewForSpec builds such a Handler); calls
// then fail exactly as the bare db functions would.
func NewDB(d *sql.DB) DB { return DB{db: d} }

// ---- health ----

// Ping checks the database connection. A nil handle reports an error rather
// than panicking, matching the handlers' "database unavailable" treatment.
func (s DB) Ping(ctx context.Context) error {
	if s.db == nil {
		return errors.New("database not configured")
	}
	return s.db.PingContext(ctx)
}

// ---- users ----

func (s DB) GetUserByID(id int) (*models.User, error) { return appdb.GetUserByID(s.db, id) }

func (s DB) GetUserByUsername(u string) (*models.User, error) {
	return appdb.GetUserByUsername(s.db, u)
}

func (s DB) GetUserByLoginOrEmail(i string) (*models.User, error) {
	return appdb.GetUserByLoginOrEmail(s.db, i)
}
func (s DB) GetAllUsers() ([]*models.User, error) { return appdb.GetAllUsers(s.db) }
func (s DB) CreateUser(username, hash, role string) error {
	return appdb.CreateUser(s.db, username, hash, role)
}

func (s DB) UpdateUserRole(id int, role string) error { return appdb.UpdateUserRole(s.db, id, role) }

func (s DB) UpdateUserActive(id int, active bool) error {
	return appdb.UpdateUserActive(s.db, id, active)
}

func (s DB) UpdateUserPassword(id int, hash string) error {
	return appdb.UpdateUserPassword(s.db, id, hash)
}

func (s DB) UpdateUserInfo(id int, displayName, email string) error {
	return appdb.UpdateUserInfo(s.db, id, displayName, email)
}

func (s DB) UpdateUserTheme(id int, theme string) error {
	return appdb.UpdateUserTheme(s.db, id, theme)
}
func (s DB) DeleteUser(id int) error       { return appdb.DeleteUser(s.db, id) }
func (s DB) BumpSessionEpoch(id int) error { return appdb.BumpSessionEpoch(s.db, id) }
func (s DB) UpsertOIDCUser(username, displayName, role string, syncRole bool) (*models.User, error) {
	return appdb.UpsertOIDCUser(s.db, username, displayName, role, syncRole)
}

func (s DB) UpdateUserTOTPPending(id int, secret string) error {
	return appdb.UpdateUserTOTPPending(s.db, id, secret)
}

func (s DB) EnableUserTOTP(id int, secret string) error {
	return appdb.EnableUserTOTP(s.db, id, secret)
}
func (s DB) DisableUserTOTP(id int) error { return appdb.DisableUserTOTP(s.db, id) }
func (s DB) GetTOTPLastStep(ctx context.Context, userID int) (int64, error) {
	return appdb.GetTOTPLastStep(ctx, s.db, userID)
}

func (s DB) SetTOTPLastStep(ctx context.Context, userID int, step int64) error {
	return appdb.SetTOTPLastStep(ctx, s.db, userID, step)
}

func (s DB) ReplaceRecoveryCodes(userID int, hashes []string) error {
	return appdb.ReplaceRecoveryCodes(s.db, userID, hashes)
}

func (s DB) GetUnusedRecoveryCodes(userID int) (map[int]string, error) {
	return appdb.GetUnusedRecoveryCodes(s.db, userID)
}
func (s DB) UseRecoveryCode(codeID int) error { return appdb.UseRecoveryCode(s.db, codeID) }
func (s DB) CreateTempUser(username, hash, role string, expiresAt time.Time, note string) (int, error) {
	return appdb.CreateTempUser(s.db, username, hash, role, expiresAt, note)
}
func (s DB) ListTempUsers() ([]appdb.TempUserRow, error) { return appdb.ListTempUsers(s.db) }
func (s DB) DeleteTempUser(id int) (bool, error)         { return appdb.DeleteTempUser(s.db, id) }

// ---- password reset ----

func (s DB) CreatePasswordResetToken(userID int, tokenHash, requestIP string, expiresAt time.Time) error {
	return appdb.CreatePasswordResetToken(s.db, userID, tokenHash, requestIP, expiresAt)
}

func (s DB) InvalidatePasswordResetTokens(userID int) error {
	return appdb.InvalidatePasswordResetTokens(s.db, userID)
}

func (s DB) GetValidPasswordResetToken(tokenHash string) (*models.PasswordResetToken, error) {
	return appdb.GetValidPasswordResetToken(s.db, tokenHash)
}

func (s DB) MarkPasswordResetTokenUsed(id int) error {
	return appdb.MarkPasswordResetTokenUsed(s.db, id)
}

// ---- certificates ----

func (s DB) GetCerts(statusFilter string) ([]*models.Certificate, error) {
	return appdb.GetCerts(s.db, statusFilter)
}
func (s DB) GetCert(id int) (*models.Certificate, error) { return appdb.GetCert(s.db, id) }
func (s DB) GetCertByName(name string) (*models.Certificate, error) {
	return appdb.GetCertByName(s.db, name)
}

func (s DB) GetCertBySerial(serial string) (*models.Certificate, error) {
	return appdb.GetCertBySerial(s.db, serial)
}
func (s DB) InsertCert(c *models.Certificate) error { return appdb.InsertCert(s.db, c) }
func (s DB) UpdateCertStatus(id int, status string) error {
	return appdb.UpdateCertStatus(s.db, id, status)
}

// ---- audit ----

func (s DB) LogAuth(username, ip string, success bool, reason string) error {
	return appdb.LogAuth(s.db, username, ip, success, reason)
}

func (s DB) GetAuthLogs(search, filter string, page, limit int) ([]*models.AuthLog, int, error) {
	return appdb.GetAuthLogs(s.db, search, filter, page, limit)
}

func (s DB) GetFailCount(username string, since time.Time) int {
	return appdb.GetFailCount(s.db, username, since)
}

func (s DB) InsertHistory(action, certName, domain, details, username, role string) error {
	return appdb.InsertHistory(s.db, action, certName, domain, details, username, role)
}

func (s DB) GetHistory(actions []string, cert string, page, limit int) ([]*models.CertHistory, int, error) {
	return appdb.GetHistory(s.db, actions, cert, page, limit)
}

// ---- ACME ----

func (s DB) GetACMECerts(ctx context.Context) ([]*models.ACMECertificate, error) {
	return appdb.GetACMECerts(ctx, s.db)
}

func (s DB) GetACMECert(ctx context.Context, id int) (*models.ACMECertificate, error) {
	return appdb.GetACMECert(ctx, s.db, id)
}

func (s DB) GetACMECertsForRenewal(ctx context.Context) ([]*models.ACMECertificate, error) {
	return appdb.GetACMECertsForRenewal(ctx, s.db)
}

func (s DB) CreateACMECert(ctx context.Context, domain, email, provider string, autoRenew bool) (int, error) {
	return appdb.CreateACMECert(ctx, s.db, domain, email, provider, autoRenew)
}

func (s DB) UpdateACMECertStatus(ctx context.Context, id int, status, lastError string) error {
	return appdb.UpdateACMECertStatus(ctx, s.db, id, status, lastError)
}

func (s DB) UpdateACMECertPaths(ctx context.Context, id int, certPath, keyPath string, issuedAt, expiresAt *time.Time) error {
	return appdb.UpdateACMECertPaths(ctx, s.db, id, certPath, keyPath, issuedAt, expiresAt)
}

func (s DB) UpdateACMECertAutoRenew(ctx context.Context, id int, autoRenew bool) error {
	return appdb.UpdateACMECertAutoRenew(ctx, s.db, id, autoRenew)
}

func (s DB) DeleteACMECert(ctx context.Context, id int) error {
	return appdb.DeleteACMECert(ctx, s.db, id)
}

func (s DB) ACMECertExists(ctx context.Context, domain string) bool {
	return appdb.ACMECertExists(ctx, s.db, domain)
}

func (s DB) GetACMESettings(ctx context.Context) (*models.ACMESettings, error) {
	return appdb.GetACMESettings(ctx, s.db)
}

func (s DB) SaveACMESettings(ctx context.Context, st *models.ACMESettings) error {
	return appdb.SaveACMESettings(ctx, s.db, st)
}

func (s DB) AddACMELog(ctx context.Context, domain, action, message string) {
	appdb.AddACMELog(ctx, s.db, domain, action, message)
}

func (s DB) ListACMELogsPaged(ctx context.Context, domain string, page, pageSize int) ([]*models.ACMELog, int, error) {
	return appdb.ListACMELogsPaged(ctx, s.db, domain, page, pageSize)
}

// ---- notifications ----

func (s DB) GetNotificationSettings(ctx context.Context) (*models.NotificationSettings, error) {
	return appdb.GetNotificationSettings(ctx, s.db)
}

func (s DB) SaveNotificationSettings(ctx context.Context, st *models.NotificationSettings) error {
	return appdb.SaveNotificationSettings(ctx, s.db, st)
}

func (s DB) AddNotificationLog(ctx context.Context, l *models.NotificationLog) error {
	return appdb.AddNotificationLog(ctx, s.db, l)
}

func (s DB) NotificationEventExists(ctx context.Context, eventKey string) bool {
	return appdb.NotificationEventExists(ctx, s.db, eventKey)
}
