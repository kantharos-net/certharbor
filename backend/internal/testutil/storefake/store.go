// Package storefake holds the in-memory store.Store fake. It is separate from
// testutil because it imports certharbor/db, and db's own tests import testutil.
package storefake

import (
	"context"
	"database/sql"
	"sort"
	"strings"
	"sync"
	"time"

	"certharbor/db"
	"certharbor/internal/store"
	"certharbor/models"
)

// FakeStore is a complete in-memory store.Store. Every method is implemented
// over maps keyed by id, records its call by name (Calls), and can be made to
// fail with FailOn. Lookups of a missing row return sql.ErrNoRows, matching
// what the certharbor/db functions surface for a missing row.
type FakeStore struct {
	mu sync.Mutex

	// ACMECertsDue is what GetACMECertsForRenewal returns; DueErr and
	// SettingsErr fail GetACMECertsForRenewal and GetACMESettings.
	ACMECertsDue []*models.ACMECertificate
	ACMESettings *models.ACMESettings
	DueErr       error
	SettingsErr  error

	// PingErr is returned by Ping.
	PingErr error

	// Seed or inspect these directly; guard with the accessors for concurrent use.
	Users         map[int]*models.User
	Certs         map[int]*models.Certificate
	ACMECerts     map[int]*models.ACMECertificate
	TempUsers     map[int]*db.TempUserRow
	ResetTokens   map[int]*models.PasswordResetToken
	RecoveryCodes map[int]map[int]string // userID -> codeID -> hash
	TOTPSteps     map[int]int64
	Notification  *models.NotificationSettings
	NotifyLogs    []*models.NotificationLog
	History       []*models.CertHistory
	// AuthLogRows are the rows GetAuthLogs pages over, newest last.
	AuthLogRows []*models.AuthLog

	nextID int
	errs   map[string]error
	calls  []string

	statuses []ACMEStatusUpdate
	paths    []ACMEPathsUpdate
	acmeLogs []ACMELogEntry
	authLogs []AuthLogEntry
}

var _ store.Store = (*FakeStore)(nil)

// ACMEStatusUpdate is one UpdateACMECertStatus call.
type ACMEStatusUpdate struct {
	ID              int
	Status, LastErr string
}

// ACMEPathsUpdate is one UpdateACMECertPaths call.
type ACMEPathsUpdate struct {
	ID                  int
	CertPath, KeyPath   string
	IssuedAt, ExpiresAt *time.Time
}

// ACMELogEntry is one AddACMELog call.
type ACMELogEntry struct{ Domain, Action, Message string }

// AuthLogEntry is one LogAuth call.
type AuthLogEntry struct {
	Username, IP, Reason string
	Success              bool
}

// FailOn makes the named store method return err on every call until it is
// called again with nil.
func (f *FakeStore) FailOn(method string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.errs == nil {
		f.errs = map[string]error{}
	}
	f.errs[method] = err
}

// Calls returns the names of the methods called so far, in order.
func (f *FakeStore) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// begin records the call, takes f.mu and returns its unlock plus any injected
// error; every method defers the unlock.
func (f *FakeStore) begin(method string) (unlock func(), err error) {
	f.mu.Lock()
	f.calls = append(f.calls, method)
	return f.mu.Unlock, f.errs[method]
}

func (f *FakeStore) id() int {
	f.nextID++
	return f.nextID
}

func sortedIDs[V any](m map[int]V) []int {
	ids := make([]int, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	return ids
}

// ---- health ----

func (f *FakeStore) Ping(context.Context) error {
	u, err := f.begin("Ping")
	defer u()
	if err != nil {
		return err
	}
	return f.PingErr
}

// ---- users ----

func (f *FakeStore) findUser(match func(*models.User) bool) (*models.User, error) {
	for _, id := range sortedIDs(f.Users) {
		if match(f.Users[id]) {
			return f.Users[id], nil
		}
	}
	return nil, sql.ErrNoRows
}

func (f *FakeStore) GetUserByID(id int) (*models.User, error) {
	u, err := f.begin("GetUserByID")
	defer u()
	if err != nil {
		return nil, err
	}
	if usr, ok := f.Users[id]; ok {
		return usr, nil
	}
	return nil, sql.ErrNoRows
}

func (f *FakeStore) GetUserByUsername(name string) (*models.User, error) {
	u, err := f.begin("GetUserByUsername")
	defer u()
	if err != nil {
		return nil, err
	}
	return f.findUser(func(x *models.User) bool { return x.Username == name })
}

func (f *FakeStore) GetUserByLoginOrEmail(ident string) (*models.User, error) {
	u, err := f.begin("GetUserByLoginOrEmail")
	defer u()
	if err != nil {
		return nil, err
	}
	return f.findUser(func(x *models.User) bool { return x.Username == ident || (x.Email != "" && x.Email == ident) })
}

func (f *FakeStore) GetAllUsers() ([]*models.User, error) {
	u, err := f.begin("GetAllUsers")
	defer u()
	if err != nil {
		return nil, err
	}
	var out []*models.User
	for _, id := range sortedIDs(f.Users) {
		out = append(out, f.Users[id])
	}
	return out, nil
}

func (f *FakeStore) CreateUser(username, hash, role string) error {
	u, err := f.begin("CreateUser")
	defer u()
	if err != nil {
		return err
	}
	if f.Users == nil {
		f.Users = map[int]*models.User{}
	}
	id := f.id()
	f.Users[id] = &models.User{ID: id, Username: username, PasswordHash: hash, Role: role, IsActive: true}
	return nil
}

// updateUser applies fn to user id under the lock.
func (f *FakeStore) updateUser(method string, id int, fn func(*models.User)) error {
	u, err := f.begin(method)
	defer u()
	if err != nil {
		return err
	}
	usr, ok := f.Users[id]
	if !ok {
		return sql.ErrNoRows
	}
	fn(usr)
	return nil
}

func (f *FakeStore) UpdateUserRole(id int, role string) error {
	return f.updateUser("UpdateUserRole", id, func(x *models.User) { x.Role = role })
}

func (f *FakeStore) UpdateUserActive(id int, active bool) error {
	return f.updateUser("UpdateUserActive", id, func(x *models.User) { x.IsActive = active })
}

func (f *FakeStore) UpdateUserPassword(id int, hash string) error {
	return f.updateUser("UpdateUserPassword", id, func(x *models.User) { x.PasswordHash = hash })
}

func (f *FakeStore) UpdateUserInfo(id int, displayName, email string) error {
	return f.updateUser("UpdateUserInfo", id, func(x *models.User) { x.DisplayName, x.Email = displayName, email })
}

func (f *FakeStore) UpdateUserTheme(id int, theme string) error {
	return f.updateUser("UpdateUserTheme", id, func(x *models.User) { x.Theme = theme })
}

func (f *FakeStore) DeleteUser(id int) error {
	u, err := f.begin("DeleteUser")
	defer u()
	if err != nil {
		return err
	}
	delete(f.Users, id)
	return nil
}

// BumpSessionEpoch only records the call: the fake keeps no epoch.
func (f *FakeStore) BumpSessionEpoch(int) error {
	u, err := f.begin("BumpSessionEpoch")
	defer u()
	return err
}

func (f *FakeStore) UpsertOIDCUser(username, displayName, role string, syncRole bool) (*models.User, error) {
	u, err := f.begin("UpsertOIDCUser")
	defer u()
	if err != nil {
		return nil, err
	}
	if usr, e := f.findUser(func(x *models.User) bool { return x.Username == username }); e == nil {
		if syncRole {
			usr.Role = role
		}
		return usr, nil
	}
	if f.Users == nil {
		f.Users = map[int]*models.User{}
	}
	id := f.id()
	usr := &models.User{ID: id, Username: username, DisplayName: displayName, Role: role, IsActive: true}
	f.Users[id] = usr
	return usr, nil
}

func (f *FakeStore) UpdateUserTOTPPending(id int, secret string) error {
	return f.updateUser("UpdateUserTOTPPending", id, func(x *models.User) { x.TOTPPendingSecret = secret })
}

func (f *FakeStore) EnableUserTOTP(id int, secret string) error {
	return f.updateUser("EnableUserTOTP", id, func(x *models.User) {
		x.TOTPEnabled, x.TOTPSecret, x.TOTPPendingSecret = true, secret, ""
	})
}

func (f *FakeStore) DisableUserTOTP(id int) error {
	return f.updateUser("DisableUserTOTP", id, func(x *models.User) {
		x.TOTPEnabled, x.TOTPSecret, x.TOTPPendingSecret = false, "", ""
	})
}

func (f *FakeStore) GetTOTPLastStep(_ context.Context, userID int) (int64, error) {
	u, err := f.begin("GetTOTPLastStep")
	defer u()
	if err != nil {
		return 0, err
	}
	return f.TOTPSteps[userID], nil
}

func (f *FakeStore) SetTOTPLastStep(_ context.Context, userID int, step int64) error {
	u, err := f.begin("SetTOTPLastStep")
	defer u()
	if err != nil {
		return err
	}
	if f.TOTPSteps == nil {
		f.TOTPSteps = map[int]int64{}
	}
	f.TOTPSteps[userID] = step
	return nil
}

func (f *FakeStore) ReplaceRecoveryCodes(userID int, hashes []string) error {
	u, err := f.begin("ReplaceRecoveryCodes")
	defer u()
	if err != nil {
		return err
	}
	if f.RecoveryCodes == nil {
		f.RecoveryCodes = map[int]map[int]string{}
	}
	codes := map[int]string{}
	for _, h := range hashes {
		codes[f.id()] = h
	}
	f.RecoveryCodes[userID] = codes
	return nil
}

func (f *FakeStore) GetUnusedRecoveryCodes(userID int) (map[int]string, error) {
	u, err := f.begin("GetUnusedRecoveryCodes")
	defer u()
	if err != nil {
		return nil, err
	}
	out := map[int]string{}
	for id, h := range f.RecoveryCodes[userID] {
		out[id] = h
	}
	return out, nil
}

func (f *FakeStore) UseRecoveryCode(codeID int) error {
	u, err := f.begin("UseRecoveryCode")
	defer u()
	if err != nil {
		return err
	}
	for _, codes := range f.RecoveryCodes {
		if _, ok := codes[codeID]; ok {
			delete(codes, codeID)
			return nil
		}
	}
	return sql.ErrNoRows
}

func (f *FakeStore) CreateTempUser(username, _, role string, expiresAt time.Time, note string) (int, error) {
	u, err := f.begin("CreateTempUser")
	defer u()
	if err != nil {
		return 0, err
	}
	if f.TempUsers == nil {
		f.TempUsers = map[int]*db.TempUserRow{}
	}
	id := f.id()
	f.TempUsers[id] = &db.TempUserRow{ID: id, Username: username, Role: role, IsActive: true, ExpiresAt: &expiresAt, Note: note}
	return id, nil
}

func (f *FakeStore) ListTempUsers() ([]db.TempUserRow, error) {
	u, err := f.begin("ListTempUsers")
	defer u()
	if err != nil {
		return nil, err
	}
	var out []db.TempUserRow
	for _, id := range sortedIDs(f.TempUsers) {
		out = append(out, *f.TempUsers[id])
	}
	return out, nil
}

func (f *FakeStore) DeleteTempUser(id int) (bool, error) {
	u, err := f.begin("DeleteTempUser")
	defer u()
	if err != nil {
		return false, err
	}
	_, ok := f.TempUsers[id]
	delete(f.TempUsers, id)
	return ok, nil
}

// ---- password reset ----

func (f *FakeStore) CreatePasswordResetToken(userID int, tokenHash, _ string, expiresAt time.Time) error {
	u, err := f.begin("CreatePasswordResetToken")
	defer u()
	if err != nil {
		return err
	}
	if f.ResetTokens == nil {
		f.ResetTokens = map[int]*models.PasswordResetToken{}
	}
	id := f.id()
	f.ResetTokens[id] = &models.PasswordResetToken{ID: id, UserID: userID, TokenHash: tokenHash, ExpiresAt: expiresAt}
	return nil
}

func (f *FakeStore) InvalidatePasswordResetTokens(userID int) error {
	u, err := f.begin("InvalidatePasswordResetTokens")
	defer u()
	if err != nil {
		return err
	}
	now := time.Now()
	for _, t := range f.ResetTokens {
		if t.UserID == userID && t.UsedAt == nil {
			t.UsedAt = &now
		}
	}
	return nil
}

// GetValidPasswordResetToken returns an unused token whose expiry is in the
// future by the wall clock, like the SQL it stands in for.
func (f *FakeStore) GetValidPasswordResetToken(tokenHash string) (*models.PasswordResetToken, error) {
	u, err := f.begin("GetValidPasswordResetToken")
	defer u()
	if err != nil {
		return nil, err
	}
	for _, id := range sortedIDs(f.ResetTokens) {
		t := f.ResetTokens[id]
		if t.TokenHash == tokenHash && t.UsedAt == nil && t.ExpiresAt.After(time.Now()) {
			return t, nil
		}
	}
	return nil, sql.ErrNoRows
}

func (f *FakeStore) MarkPasswordResetTokenUsed(id int) error {
	u, err := f.begin("MarkPasswordResetTokenUsed")
	defer u()
	if err != nil {
		return err
	}
	t, ok := f.ResetTokens[id]
	if !ok {
		return sql.ErrNoRows
	}
	now := time.Now()
	t.UsedAt = &now
	return nil
}

// ---- certificates ----

func (f *FakeStore) findCert(match func(*models.Certificate) bool) (*models.Certificate, error) {
	for _, id := range sortedIDs(f.Certs) {
		if match(f.Certs[id]) {
			return f.Certs[id], nil
		}
	}
	return nil, sql.ErrNoRows
}

func (f *FakeStore) GetCerts(statusFilter string) ([]*models.Certificate, error) {
	u, err := f.begin("GetCerts")
	defer u()
	if err != nil {
		return nil, err
	}
	var out []*models.Certificate
	for _, id := range sortedIDs(f.Certs) {
		if c := f.Certs[id]; statusFilter == "" || c.Status == statusFilter {
			out = append(out, c)
		}
	}
	return out, nil
}

func (f *FakeStore) GetCert(id int) (*models.Certificate, error) {
	u, err := f.begin("GetCert")
	defer u()
	if err != nil {
		return nil, err
	}
	if c, ok := f.Certs[id]; ok {
		return c, nil
	}
	return nil, sql.ErrNoRows
}

func (f *FakeStore) GetCertByName(name string) (*models.Certificate, error) {
	u, err := f.begin("GetCertByName")
	defer u()
	if err != nil {
		return nil, err
	}
	return f.findCert(func(c *models.Certificate) bool { return c.Name == name })
}

func (f *FakeStore) GetCertBySerial(serial string) (*models.Certificate, error) {
	u, err := f.begin("GetCertBySerial")
	defer u()
	if err != nil {
		return nil, err
	}
	return f.findCert(func(c *models.Certificate) bool { return c.Serial == serial })
}

// InsertCert stores a copy of c and writes the new id back into c.ID.
func (f *FakeStore) InsertCert(c *models.Certificate) error {
	u, err := f.begin("InsertCert")
	defer u()
	if err != nil {
		return err
	}
	if f.Certs == nil {
		f.Certs = map[int]*models.Certificate{}
	}
	c.ID = f.id()
	cp := *c
	f.Certs[c.ID] = &cp
	return nil
}

func (f *FakeStore) UpdateCertStatus(id int, status string) error {
	u, err := f.begin("UpdateCertStatus")
	defer u()
	if err != nil {
		return err
	}
	c, ok := f.Certs[id]
	if !ok {
		return sql.ErrNoRows
	}
	c.Status = status
	return nil
}

// ---- audit ----

func (f *FakeStore) LogAuth(username, ip string, success bool, reason string) error {
	u, err := f.begin("LogAuth")
	defer u()
	if err != nil {
		return err
	}
	f.authLogs = append(f.authLogs, AuthLogEntry{username, ip, reason, success})
	return nil
}

// GetAuthLogs pages AuthLogRows, filtering by username substring (search) and
// "ok"/"fail" (filter).
func (f *FakeStore) GetAuthLogs(search, filter string, page, limit int) ([]*models.AuthLog, int, error) {
	u, err := f.begin("GetAuthLogs")
	defer u()
	if err != nil {
		return nil, 0, err
	}
	var rows []*models.AuthLog
	for _, r := range f.AuthLogRows {
		if search != "" && !strings.Contains(r.Username, search) && !strings.Contains(r.Reason, search) {
			continue
		}
		if (filter == "ok" && !r.Success) || (filter == "fail" && r.Success) {
			continue
		}
		rows = append(rows, r)
	}
	return pageOf(rows, page, limit), len(rows), nil
}

func (f *FakeStore) GetFailCount(username string, since time.Time) int {
	u, _ := f.begin("GetFailCount")
	defer u()
	n := 0
	for _, r := range f.AuthLogRows {
		if r.Username == username && !r.Success && !r.CreatedAt.Before(since) {
			n++
		}
	}
	return n
}

func (f *FakeStore) InsertHistory(action, certName, domain, details, username, role string) error {
	u, err := f.begin("InsertHistory")
	defer u()
	if err != nil {
		return err
	}
	f.History = append(f.History, &models.CertHistory{
		ID: f.id(), Action: action, CertName: certName, Domain: domain,
		Details: details, Username: username, Role: role, CreatedAt: time.Now(),
	})
	return nil
}

// GetHistory filters by action set and cert name, newest first.
func (f *FakeStore) GetHistory(actions []string, cert string, page, limit int) ([]*models.CertHistory, int, error) {
	u, err := f.begin("GetHistory")
	defer u()
	if err != nil {
		return nil, 0, err
	}
	var rows []*models.CertHistory
	for i := len(f.History) - 1; i >= 0; i-- {
		h := f.History[i]
		if cert != "" && h.CertName != cert {
			continue
		}
		if len(actions) > 0 && !has(actions, h.Action) {
			continue
		}
		rows = append(rows, h)
	}
	return pageOf(rows, page, limit), len(rows), nil
}

// ---- ACME ----

func (f *FakeStore) GetACMECerts(context.Context) ([]*models.ACMECertificate, error) {
	u, err := f.begin("GetACMECerts")
	defer u()
	if err != nil {
		return nil, err
	}
	var out []*models.ACMECertificate
	for _, id := range sortedIDs(f.ACMECerts) {
		cp := *f.ACMECerts[id]
		out = append(out, &cp)
	}
	return out, nil
}

func (f *FakeStore) GetACMECert(_ context.Context, id int) (*models.ACMECertificate, error) {
	u, err := f.begin("GetACMECert")
	defer u()
	if err != nil {
		return nil, err
	}
	// A copy, as a database row would be: background issuance goroutines
	// mutate the stored row while the caller still reads its snapshot.
	if c, ok := f.ACMECerts[id]; ok {
		cp := *c
		return &cp, nil
	}
	return nil, sql.ErrNoRows
}

func (f *FakeStore) GetACMECertsForRenewal(context.Context) ([]*models.ACMECertificate, error) {
	u, err := f.begin("GetACMECertsForRenewal")
	defer u()
	if err != nil {
		return nil, err
	}
	return f.ACMECertsDue, f.DueErr
}

func (f *FakeStore) CreateACMECert(_ context.Context, domain, email, provider string, autoRenew bool) (int, error) {
	u, err := f.begin("CreateACMECert")
	defer u()
	if err != nil {
		return 0, err
	}
	if f.ACMECerts == nil {
		f.ACMECerts = map[int]*models.ACMECertificate{}
	}
	id := f.id()
	f.ACMECerts[id] = &models.ACMECertificate{ID: id, Domain: domain, Email: email, Provider: provider, AutoRenew: autoRenew, Status: "pending"}
	return id, nil
}

func (f *FakeStore) UpdateACMECertStatus(_ context.Context, id int, status, lastError string) error {
	u, err := f.begin("UpdateACMECertStatus")
	defer u()
	if err != nil {
		return err
	}
	f.statuses = append(f.statuses, ACMEStatusUpdate{id, status, lastError})
	if c, ok := f.ACMECerts[id]; ok {
		c.Status, c.LastError = status, lastError
	}
	return nil
}

func (f *FakeStore) UpdateACMECertPaths(_ context.Context, id int, certPath, keyPath string, issuedAt, expiresAt *time.Time) error {
	u, err := f.begin("UpdateACMECertPaths")
	defer u()
	if err != nil {
		return err
	}
	f.paths = append(f.paths, ACMEPathsUpdate{id, certPath, keyPath, issuedAt, expiresAt})
	if c, ok := f.ACMECerts[id]; ok {
		c.CertPath, c.KeyPath, c.IssuedAt, c.ExpiresAt = certPath, keyPath, issuedAt, expiresAt
	}
	return nil
}

func (f *FakeStore) UpdateACMECertAutoRenew(_ context.Context, id int, autoRenew bool) error {
	u, err := f.begin("UpdateACMECertAutoRenew")
	defer u()
	if err != nil {
		return err
	}
	c, ok := f.ACMECerts[id]
	if !ok {
		return sql.ErrNoRows
	}
	c.AutoRenew = autoRenew
	return nil
}

func (f *FakeStore) DeleteACMECert(_ context.Context, id int) error {
	u, err := f.begin("DeleteACMECert")
	defer u()
	if err != nil {
		return err
	}
	delete(f.ACMECerts, id)
	return nil
}

func (f *FakeStore) ACMECertExists(_ context.Context, domain string) bool {
	u, _ := f.begin("ACMECertExists")
	defer u()
	for _, c := range f.ACMECerts {
		if c.Domain == domain {
			return true
		}
	}
	return false
}

func (f *FakeStore) GetACMESettings(context.Context) (*models.ACMESettings, error) {
	u, err := f.begin("GetACMESettings")
	defer u()
	if err != nil {
		return nil, err
	}
	if f.SettingsErr != nil {
		return nil, f.SettingsErr
	}
	if f.ACMESettings == nil {
		return &models.ACMESettings{}, nil
	}
	return f.ACMESettings, nil
}

func (f *FakeStore) SaveACMESettings(_ context.Context, st *models.ACMESettings) error {
	u, err := f.begin("SaveACMESettings")
	defer u()
	if err != nil {
		return err
	}
	cp := *st
	f.ACMESettings = &cp
	return nil
}

func (f *FakeStore) AddACMELog(_ context.Context, domain, action, message string) {
	u, _ := f.begin("AddACMELog")
	defer u()
	f.acmeLogs = append(f.acmeLogs, ACMELogEntry{domain, action, message})
}

// ListACMELogsPaged pages the recorded ACME log, newest first, optionally
// filtered to one domain.
func (f *FakeStore) ListACMELogsPaged(_ context.Context, domain string, page, pageSize int) ([]*models.ACMELog, int, error) {
	u, err := f.begin("ListACMELogsPaged")
	defer u()
	if err != nil {
		return nil, 0, err
	}
	var rows []*models.ACMELog
	for i := len(f.acmeLogs) - 1; i >= 0; i-- {
		l := f.acmeLogs[i]
		if domain == "" || l.Domain == domain {
			rows = append(rows, &models.ACMELog{ID: i + 1, Domain: l.Domain, Action: l.Action, Message: l.Message})
		}
	}
	return pageOf(rows, page, pageSize), len(rows), nil
}

// ---- notifications ----

func (f *FakeStore) GetNotificationSettings(context.Context) (*models.NotificationSettings, error) {
	u, err := f.begin("GetNotificationSettings")
	defer u()
	if err != nil {
		return nil, err
	}
	if f.Notification == nil {
		return &models.NotificationSettings{}, nil
	}
	cp := *f.Notification
	return &cp, nil
}

func (f *FakeStore) SaveNotificationSettings(_ context.Context, st *models.NotificationSettings) error {
	u, err := f.begin("SaveNotificationSettings")
	defer u()
	if err != nil {
		return err
	}
	cp := *st
	f.Notification = &cp
	return nil
}

func (f *FakeStore) AddNotificationLog(_ context.Context, l *models.NotificationLog) error {
	u, err := f.begin("AddNotificationLog")
	defer u()
	if err != nil {
		return err
	}
	cp := *l
	cp.ID = f.id()
	f.NotifyLogs = append(f.NotifyLogs, &cp)
	return nil
}

func (f *FakeStore) NotificationEventExists(_ context.Context, eventKey string) bool {
	u, _ := f.begin("NotificationEventExists")
	defer u()
	for _, l := range f.NotifyLogs {
		if l.EventKey == eventKey {
			return true
		}
	}
	return false
}

func has(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// pageOf returns the 1-based page of rows; limit <= 0 returns everything.
func pageOf[T any](rows []T, page, limit int) []T {
	if limit <= 0 {
		return rows
	}
	if page < 1 {
		page = 1
	}
	start := (page - 1) * limit
	if start >= len(rows) {
		return nil
	}
	end := min(start+limit, len(rows))
	return rows[start:end]
}

// StatusUpdates returns the recorded UpdateACMECertStatus calls.
func (f *FakeStore) StatusUpdates() []ACMEStatusUpdate {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ACMEStatusUpdate(nil), f.statuses...)
}

// PathUpdates returns the recorded UpdateACMECertPaths calls.
func (f *FakeStore) PathUpdates() []ACMEPathsUpdate {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ACMEPathsUpdate(nil), f.paths...)
}

// ACMELogs returns the recorded AddACMELog calls.
func (f *FakeStore) ACMELogs() []ACMELogEntry {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ACMELogEntry(nil), f.acmeLogs...)
}

// AuthLogs returns the recorded LogAuth calls.
func (f *FakeStore) AuthLogs() []AuthLogEntry {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]AuthLogEntry(nil), f.authLogs...)
}
