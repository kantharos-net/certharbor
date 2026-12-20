package handlers

import (
	"bytes"
	"context"
	"errors"
	"image/png"
	"strings"
	"testing"
	"time"

	"certharbor/internal/clock"

	"github.com/pquerna/otp/totp"
)

func TestGetMfaStatus(t *testing.T) {
	h, st := identityHandler(nil)
	addUser(st, 1, "off", "viewer")
	pending := addUser(st, 2, "pending", "viewer")
	pending.TOTPPendingSecret = "ABC"
	on := addUser(st, 3, "on", "viewer")
	on.TOTPEnabled = true

	cases := map[int]MfaStatus{1: {}, 2: {PendingEnrollment: true}, 3: {Enabled: true}}
	for id, want := range cases {
		got, err := h.GetMfaStatus(id)
		if err != nil || *got != want {
			t.Errorf("user %d: got %+v err %v, want %+v", id, got, err, want)
		}
	}
	if _, err := h.GetMfaStatus(99); err == nil {
		t.Error("missing user must error")
	}
	st.FailOn("GetUserByID", errBoom)
	if _, err := h.GetMfaStatus(1); !errors.Is(err, errBoom) {
		t.Errorf("store error not propagated: %v", err)
	}
}

func TestMfaEnrollment_StartQRConfirmRoundTrip(t *testing.T) {
	h, st := identityHandler(nil)
	addUser(st, 1, "alice", "viewer")

	secret, err := h.StartMfaEnrollment(1)
	if err != nil || secret == "" {
		t.Fatalf("start: %q %v", secret, err)
	}
	if st.Users[1].TOTPPendingSecret != secret || st.Users[1].TOTPEnabled {
		t.Fatal("secret must be parked as pending, not enabled")
	}

	img, err := h.MfaEnrollmentQR(1)
	if err != nil || len(img) == 0 {
		t.Fatalf("qr: %d bytes, %v", len(img), err)
	}
	if _, err := png.Decode(bytes.NewReader(img)); err != nil {
		t.Fatalf("qr is not a PNG: %v", err)
	}

	if _, err := h.ConfirmMfaEnrollment(reqFrom("203.0.113.9"), 1, "000000"); err == nil || !isValidation(err) {
		t.Fatalf("wrong code must be a validation error, got %v", err)
	}
	if st.Users[1].TOTPEnabled {
		t.Fatal("a wrong code must not enable 2FA")
	}

	code, _ := totp.GenerateCode(secret, time.Now())
	codes, err := h.ConfirmMfaEnrollment(reqFrom("203.0.113.9"), 1, " "+code+" ")
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	if len(codes) != 8 || len(st.RecoveryCodes[1]) != 8 {
		t.Fatalf("recovery codes: returned %d stored %d", len(codes), len(st.RecoveryCodes[1]))
	}
	u := st.Users[1]
	if !u.TOTPEnabled || u.TOTPSecret != secret || u.TOTPPendingSecret != "" {
		t.Fatalf("user after confirm = %+v", u)
	}
	// Plaintext codes verify against the stored hashes, which are not the plaintext.
	for _, hash := range st.RecoveryCodes[1] {
		if strings.Contains(strings.Join(codes, ","), hash) {
			t.Fatal("plaintext recovery code stored unhashed")
		}
	}
	if !h.verifyRecoveryCode(1, strings.ToLower(codes[3])) {
		t.Fatal("returned recovery code does not verify")
	}
	wantAudit(t, st, "2FA enabled")

	if _, err := h.StartMfaEnrollment(1); err == nil || !isValidation(err) {
		t.Fatalf("enrolling when already enabled must be a validation error, got %v", err)
	}
	if img, err := h.MfaEnrollmentQR(1); img != nil || err != nil {
		t.Fatalf("no QR once enrolled: %v %v", img, err)
	}
}

func TestMfaEnrollment_ErrorPaths(t *testing.T) {
	h, st := identityHandler(nil)
	addUser(st, 1, "alice", "viewer")

	if _, err := h.StartMfaEnrollment(42); err == nil {
		t.Errorf("unknown user: %v", err)
	}
	if img, err := h.MfaEnrollmentQR(1); img != nil || err != nil {
		t.Errorf("QR without pending secret = %v %v", img, err)
	}
	st.Users[1].TOTPPendingSecret = "not base32 !!"
	if img, err := h.MfaEnrollmentQR(1); img != nil || err != nil {
		t.Errorf("QR with corrupt secret must 404 (nil,nil), got %v %v", img, err)
	}
	if _, err := h.ConfirmMfaEnrollment(reqFrom("203.0.113.9"), 99, "123456"); err == nil {
		t.Errorf("confirm for unknown user must fail")
	}

	st.Users[1].TOTPPendingSecret = "JBSWY3DPEHPK3PXP"
	code, _ := totp.GenerateCode("JBSWY3DPEHPK3PXP", time.Now())
	st.FailOn("EnableUserTOTP", errBoom)
	if _, err := h.ConfirmMfaEnrollment(reqFrom("203.0.113.9"), 1, code); !errors.Is(err, errBoom) {
		t.Errorf("enable failure: %v", err)
	}
	st.FailOn("EnableUserTOTP", nil)
	st.FailOn("ReplaceRecoveryCodes", errBoom)
	if _, err := h.ConfirmMfaEnrollment(reqFrom("203.0.113.9"), 1, code); !errors.Is(err, errBoom) {
		t.Errorf("recovery code failure: %v", err)
	}
	st.FailOn("ReplaceRecoveryCodes", nil)
	st.Users[1].TOTPEnabled = false // the failed confirm above had already enabled it

	st.FailOn("GetUserByID", errBoom)
	if _, err := h.StartMfaEnrollment(1); !errors.Is(err, errBoom) {
		t.Errorf("start lookup failure: %v", err)
	}
	if _, err := h.MfaEnrollmentQR(1); !errors.Is(err, errBoom) {
		t.Errorf("qr lookup failure: %v", err)
	}
	if _, err := h.ConfirmMfaEnrollment(reqFrom("203.0.113.9"), 1, code); !errors.Is(err, errBoom) {
		t.Errorf("confirm lookup failure: %v", err)
	}
	st.FailOn("GetUserByID", nil)
	st.FailOn("UpdateUserTOTPPending", errBoom)
	if _, err := h.StartMfaEnrollment(1); !errors.Is(err, errBoom) {
		t.Errorf("pending write failure: %v", err)
	}
}

func TestDisableMfa(t *testing.T) {
	h, st := identityHandler(nil)
	h.SetClock(clock.NewFake(time.Now()))
	u := addUser(st, 1, "alice", "viewer")
	secret := "JBSWY3DPEHPK3PXP" //nolint:gosec // G101: well-known TOTP test vector
	u.TOTPEnabled, u.TOTPSecret = true, secret
	ctx := context.Background()
	r := reqFrom("203.0.113.9")
	code, _ := totp.GenerateCode(secret, time.Now())

	if err := h.DisableMfa(ctx, r, 1, "wrong-password", code); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	if err := h.DisableMfa(ctx, r, 1, goodPassword, "000000"); err == nil || !isValidation(err) {
		t.Fatalf("wrong code: %v", err)
	}
	if !st.Users[1].TOTPEnabled {
		t.Fatal("failed reauth must leave 2FA enabled")
	}
	st.FailOn("DisableUserTOTP", errBoom)
	if err := h.DisableMfa(ctx, r, 1, goodPassword, code); !errors.Is(err, errBoom) {
		t.Fatalf("store failure: %v", err)
	}
	st.FailOn("DisableUserTOTP", nil)
	delete(st.TOTPSteps, 1)

	if err := h.DisableMfa(ctx, r, 1, goodPassword, " "+code+" "); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if st.Users[1].TOTPEnabled || st.Users[1].TOTPSecret != "" {
		t.Fatalf("user after disable = %+v", st.Users[1])
	}
	wantAudit(t, st, "2FA disabled")

	if err := h.DisableMfa(ctx, r, 1, goodPassword, code); err == nil || !isValidation(err) {
		t.Fatalf("disabling when off: %v", err)
	}
	st.FailOn("GetUserByID", errBoom)
	if err := h.DisableMfa(ctx, r, 1, goodPassword, code); !errors.Is(err, errBoom) {
		t.Fatalf("lookup failure: %v", err)
	}
}

func TestValidateTOTPWithReplay(t *testing.T) {
	h, st := identityHandler(nil)
	clk := clock.NewFake(time.Now())
	h.SetClock(clk)
	secret := "JBSWY3DPEHPK3PXP" //nolint:gosec // G101: well-known TOTP test vector
	code, _ := totp.GenerateCode(secret, time.Now())
	ctx := context.Background()

	if h.validateTOTPWithReplayCtx(ctx, 1, secret, "000000") {
		t.Fatal("bad code accepted")
	}
	if !h.validateTOTPWithReplayCtx(ctx, 1, secret, code) {
		t.Fatal("fresh code rejected")
	}
	if h.validateTOTPWithReplayCtx(ctx, 1, secret, code) {
		t.Fatal("replayed code accepted")
	}

	// A read failure fails open, a write failure still accepts the code.
	st.FailOn("GetTOTPLastStep", errBoom)
	if !h.validateTOTPWithReplayCtx(ctx, 2, secret, code) {
		t.Fatal("read failure must fail open")
	}
	st.FailOn("GetTOTPLastStep", nil)
	st.FailOn("SetTOTPLastStep", errBoom)
	if !h.validateTOTPWithReplayCtx(ctx, 3, secret, code) {
		t.Fatal("write failure must still accept a valid code")
	}
}

func TestVerifyRecoveryCode_StoreErrorRejects(t *testing.T) {
	h, st := identityHandler(nil)
	_, hashes := generateRecoveryCodes(1)
	_ = st.ReplaceRecoveryCodes(1, hashes)
	st.FailOn("GetUnusedRecoveryCodes", errBoom)
	if h.verifyRecoveryCode(1, "AAAAAA-BBBBBB-CCCCCC") {
		t.Fatal("must not accept when the store fails")
	}
	st.FailOn("GetUnusedRecoveryCodes", nil)
	if h.verifyRecoveryCode(1, "AAAAAA-BBBBBB-CCCCCC") {
		t.Fatal("unknown code accepted")
	}
}

func TestBuildTOTPQRPNG_RejectsNonBase32Secret(t *testing.T) {
	if _, err := buildTOTPQRPNG("alice", "!!!not-base32!!!"); err == nil {
		t.Fatal("expected a decode error")
	}
}
