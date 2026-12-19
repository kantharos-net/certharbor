package testutil

import (
	"context"
	"sync"
	"time"

	"certharbor/internal/store"
	"certharbor/models"
)

// FakeStore is an in-memory store.Store. It implements the ACME and audit
// domains fully, because those are what the handlers migrated so far use.
// The embedded nil store.Store means any method not overridden here panics
// with a nil dereference: that is deliberate, a test that reaches an
// unfaked method should fail loudly and the method should be added here when
// its call site is migrated.
type FakeStore struct {
	store.Store

	mu sync.Mutex

	ACMECertsDue []*models.ACMECertificate
	ACMESettings *models.ACMESettings
	DueErr       error
	SettingsErr  error

	// Recorded effects, read them through the accessors.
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

func (f *FakeStore) GetACMECertsForRenewal(context.Context) ([]*models.ACMECertificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ACMECertsDue, f.DueErr
}

func (f *FakeStore) GetACMESettings(context.Context) (*models.ACMESettings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.SettingsErr != nil {
		return nil, f.SettingsErr
	}
	if f.ACMESettings == nil {
		return &models.ACMESettings{}, nil
	}
	return f.ACMESettings, nil
}

func (f *FakeStore) UpdateACMECertStatus(_ context.Context, id int, status, lastError string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statuses = append(f.statuses, ACMEStatusUpdate{id, status, lastError})
	return nil
}

func (f *FakeStore) UpdateACMECertPaths(_ context.Context, id int, certPath, keyPath string, issuedAt, expiresAt *time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paths = append(f.paths, ACMEPathsUpdate{id, certPath, keyPath, issuedAt, expiresAt})
	return nil
}

func (f *FakeStore) AddACMELog(_ context.Context, domain, action, message string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.acmeLogs = append(f.acmeLogs, ACMELogEntry{domain, action, message})
}

func (f *FakeStore) LogAuth(username, ip string, success bool, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.authLogs = append(f.authLogs, AuthLogEntry{username, ip, reason, success})
	return nil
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
