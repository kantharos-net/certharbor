package storefake

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"certharbor/models"
)

func TestFakeStoreUserRoundTrip(t *testing.T) {
	f := &FakeStore{}
	if err := f.CreateUser("alice", "hash", "admin"); err != nil {
		t.Fatal(err)
	}
	u, err := f.GetUserByUsername("alice")
	if err != nil || u.Role != "admin" || !u.IsActive {
		t.Fatalf("got %+v, %v", u, err)
	}
	if err := f.EnableUserTOTP(u.ID, "sec"); err != nil {
		t.Fatal(err)
	}
	got, _ := f.GetUserByID(u.ID)
	if !got.TOTPEnabled || got.TOTPSecret != "sec" {
		t.Fatalf("totp not enabled: %+v", got)
	}
	if _, err := f.GetUserByID(999); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("want ErrNoRows, got %v", err)
	}
}

func TestFakeStoreResetTokenExpiryAndUse(t *testing.T) {
	f := &FakeStore{}
	_ = f.CreatePasswordResetToken(1, "h", "ip", time.Now().Add(time.Hour))
	tok, err := f.GetValidPasswordResetToken("h")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.MarkPasswordResetTokenUsed(tok.ID)
	if _, err := f.GetValidPasswordResetToken("h"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("used token still valid: %v", err)
	}
}

func TestFakeStoreFailOnAndCalls(t *testing.T) {
	f := &FakeStore{}
	boom := errors.New("boom")
	f.FailOn("Ping", boom)
	if err := f.Ping(context.Background()); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
	f.FailOn("Ping", nil)
	if err := f.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c := f.Calls(); len(c) != 2 || c[0] != "Ping" {
		t.Fatalf("calls = %v", c)
	}
}

func TestFakeStoreCertsAndHistoryPaging(t *testing.T) {
	f := &FakeStore{}
	c := &models.Certificate{Name: "a", Serial: "s1", Status: "active"}
	_ = f.InsertCert(c)
	if got, _ := f.GetCertBySerial("s1"); got == nil || got.ID != c.ID {
		t.Fatalf("lookup by serial failed: %+v", got)
	}
	_ = f.UpdateCertStatus(c.ID, "revoked")
	if l, _ := f.GetCerts("active"); len(l) != 0 {
		t.Fatalf("status filter: %v", l)
	}
	for i := 0; i < 3; i++ {
		_ = f.InsertHistory("issue", "a", "d", "", "u", "admin")
	}
	rows, total, _ := f.GetHistory(nil, "a", 2, 2)
	if total != 3 || len(rows) != 1 {
		t.Fatalf("page 2: %d rows of %d", len(rows), total)
	}
}

func TestFakeStoreNotificationAndACME(t *testing.T) {
	f := &FakeStore{}
	ctx := context.Background()
	_ = f.AddNotificationLog(ctx, &models.NotificationLog{EventKey: "k"})
	if !f.NotificationEventExists(ctx, "k") || f.NotificationEventExists(ctx, "x") {
		t.Fatal("event exists mismatch")
	}
	id, _ := f.CreateACMECert(ctx, "example.org", "e", "http01", true)
	if !f.ACMECertExists(ctx, "example.org") {
		t.Fatal("cert should exist")
	}
	_ = f.UpdateACMECertStatus(ctx, id, "error", "bad")
	c, _ := f.GetACMECert(ctx, id)
	if c.Status != "error" || c.LastError != "bad" {
		t.Fatalf("%+v", c)
	}
}
