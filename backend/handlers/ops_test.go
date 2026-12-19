package handlers

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"certharbor/config"
	"certharbor/internal/clock"
	"certharbor/internal/testutil"
	"certharbor/internal/testutil/storefake"
	"certharbor/models"
	"certharbor/stepca"
)

// ─── errors.go / safego.go ────────────────────────────────────────────────────

func TestValidationError_MessageAndUnwrapKind(t *testing.T) {
	err := NewValidationError("bad input")
	var ve *ValidationError
	if !errors.As(err, &ve) || err.Error() != "bad input" {
		t.Errorf("err = %v", err)
	}
	if errors.As(ErrInvalidCredentials, &ve) {
		t.Error("ErrInvalidCredentials must stay distinct from ValidationError (401 vs 422)")
	}
}

func TestSafeGo_RunsFnAndSurvivesPanic(t *testing.T) {
	done := make(chan struct{})
	safeGo("ok", func() { close(done) })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("fn never ran")
	}

	after := make(chan struct{})
	SafeGoExported("boom", func() {
		defer close(after)
		panic("expected in test")
	})
	select {
	case <-after:
	case <-time.After(5 * time.Second):
		t.Fatal("panicking goroutine did not finish")
	}
	// The process is still alive and further goroutines still run.
	again := make(chan struct{})
	safeGo("again", func() { close(again) })
	<-again
}

// ─── handler.go ───────────────────────────────────────────────────────────────

func TestHandlerConstructorsAndAccessors(t *testing.T) {
	st := testStore()
	cfg := &config.Config{}
	h := New(nil, cfg, st)
	if h.Cfg() != cfg || h.Store() != st || h.DB() != nil {
		t.Error("accessors must return what the constructor was given")
	}
	if NewForSpec() == nil {
		t.Error("NewForSpec returned nil")
	}
	if NewWithFS(nil, cfg, st, nil) == nil {
		t.Error("NewWithFS returned nil")
	}
}

func TestHandlerCookieNames_PrefixFollowsSecureFlag(t *testing.T) {
	insecure := testStore()
	insecure.Options.Secure = false
	plain := New(nil, &config.Config{}, insecure)
	secure := testStore()
	secure.Options.Secure = true
	sec := New(nil, &config.Config{}, secure)

	if strings.HasPrefix(plain.CSRFCookieName(), "__Host-") || strings.HasPrefix(plain.OIDCCookieName(), "__Host-") {
		t.Errorf("insecure store must not use __Host- names: %q %q", plain.CSRFCookieName(), plain.OIDCCookieName())
	}
	for _, n := range []string{sec.SessionCookieName(), sec.CSRFCookieName(), sec.OIDCCookieName()} {
		if !strings.HasPrefix(n, "__Host-") {
			t.Errorf("secure store cookie %q lacks __Host- prefix", n)
		}
	}
}

func TestSetCSRFCookie_ReadableAndStrict(t *testing.T) {
	h := New(nil, &config.Config{}, testStore())
	rr := httptest.NewRecorder()
	h.SetCSRFCookie(rr, "tok-123")
	cs := rr.Result().Cookies()
	if len(cs) != 1 {
		t.Fatalf("cookies = %v", cs)
	}
	c := cs[0]
	if c.Name != h.CSRFCookieName() || c.Value != "tok-123" || c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
		t.Errorf("csrf cookie = %+v", c)
	}
}

func TestBumpSessionEpochAndUserLoader_GoThroughStore(t *testing.T) {
	fs := &storefake.FakeStore{Users: map[int]*models.User{4: {ID: 4, Username: "bob"}}}
	h := New(nil, &config.Config{}, testStore())
	h.SetStore(fs)

	if err := h.BumpSessionEpoch(4); err != nil {
		t.Fatal(err)
	}
	if got := fs.Calls(); len(got) != 1 || got[0] != "BumpSessionEpoch" {
		t.Errorf("calls = %v", got)
	}
	u, err := h.UserLoader()(4)
	if err != nil || u.Username != "bob" {
		t.Errorf("loader = %+v, %v", u, err)
	}
	if _, err := h.UserLoader()(99); err == nil {
		t.Error("unknown user must error")
	}
	fs.FailOn("BumpSessionEpoch", errors.New("db down"))
	if err := h.BumpSessionEpoch(4); err == nil {
		t.Error("store error must surface")
	}
}

func TestCAClient_InjectedClientIsReturnedAndCached(t *testing.T) {
	h := newMinimalHandler(&config.Config{})
	fake := &testutil.FakeCA{}
	h.SetCAClient(fake)
	got, err := h.caClient()
	if err != nil || got != stepca.CA(fake) {
		t.Errorf("caClient = %v, %v", got, err)
	}
}

func TestSessionInfo_ThemeComesFromStoredUser(t *testing.T) {
	fs := &storefake.FakeStore{Users: map[int]*models.User{3: {ID: 3, Username: "amy", Theme: "light"}}}
	h := newMinimalHandler(&config.Config{})
	h.SetStore(fs)

	si := h.sessionInfo(sessionRequest(t, h, 3, "amy", "admin"))
	if si.UserID != 3 || si.Username != "amy" || si.Role != "admin" || si.Theme != "light" {
		t.Errorf("session info = %+v", si)
	}
	anon := h.sessionInfo(httptest.NewRequest("GET", "/", nil))
	if anon.UserID != 0 || anon.Theme != "dark" {
		t.Errorf("anonymous info = %+v", anon)
	}
	// A user the store cannot find keeps the default theme.
	if si := h.sessionInfo(sessionRequest(t, h, 77, "ghost", "viewer")); si.Theme != "dark" {
		t.Errorf("unknown user theme = %q", si.Theme)
	}
}

func TestCSRFOK_RequiresMatchingNonEmptyToken(t *testing.T) {
	h := newMinimalHandler(&config.Config{})
	withToken := func(session, form string) bool {
		r := httptest.NewRequest("POST", "/", strings.NewReader("csrf_token="+form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, c := range injectSession(t, h.store, map[interface{}]interface{}{"csrf_token": session}) {
			r.AddCookie(c)
		}
		return h.csrfOK(r)
	}
	if !withToken("abc", "abc") {
		t.Error("matching tokens must pass")
	}
	if withToken("abc", "abd") {
		t.Error("mismatched token must fail")
	}
	if withToken("", "") {
		t.Error("empty tokens must never match")
	}
}

func TestOIDCSession_ShortLivedLaxAndClearable(t *testing.T) {
	h := newMinimalHandler(&config.Config{})
	r := httptest.NewRequest("GET", "/", nil)
	s := h.oidcSession(r)
	if s.Options.MaxAge != 300 || s.Options.SameSite != http.SameSiteLaxMode || !s.Options.HttpOnly {
		t.Errorf("options = %+v", s.Options)
	}
	s.Values["state"] = "x"
	rr := httptest.NewRecorder()
	h.clearOIDCSession(rr, r, s)
	if len(s.Values) != 0 {
		t.Error("values must be dropped")
	}
	cs := rr.Result().Cookies()
	if len(cs) != 1 || cs[0].MaxAge >= 0 {
		t.Errorf("clear must expire the cookie: %+v", cs)
	}
}

func TestInitOIDC_DiscoversProviderOnConstruction(t *testing.T) {
	fp := newFakeProvider(t)
	defer fp.close()
	cfg := testConfig(fp.server.URL)

	h := NewWithFS(nil, cfg, testStore(), nil)

	if h.oidcOAuth2Config == nil || h.oidcVerifier == nil {
		t.Fatal("OIDC wiring missing after discovery")
	}
	if h.oidcOAuth2Config.Endpoint.AuthURL != fp.server.URL+"/auth" || h.oidcOAuth2Config.ClientID != cfg.OIDCClientID {
		t.Errorf("oauth2 config = %+v", h.oidcOAuth2Config)
	}
}

// ─── notifications.go ─────────────────────────────────────────────────────────

func notifHandler(fs *storefake.FakeStore) *Handler {
	h := newMinimalHandler(&config.Config{})
	h.SetStore(fs)
	return h
}

func TestNotificationSettings_GetOmitsPasswordAndPatchRoundTrips(t *testing.T) {
	ctx := context.Background()
	fs := &storefake.FakeStore{Notification: &models.NotificationSettings{
		SMTPHost: "smtp.example.com", SMTPPassword: "s3cret", SMTPFrom: "a@example.com", ExpiryDays: 14,
	}}
	h := notifHandler(fs)

	row, err := h.NotificationSettings(ctx)
	if err != nil || row.SMTPHost != "smtp.example.com" || row.ExpiryDays != 14 {
		t.Fatalf("get = %+v, %v", row, err)
	}

	days := 7
	enabled := true
	url := "https://hooks.example.com/x"
	row, err = h.UpdateNotificationSettings(ctx, &NotificationSettingsPatch{ExpiryDays: &days, WebhookEnabled: &enabled, WebhookURL: &url})
	if err != nil || row.ExpiryDays != 7 || !row.WebhookEnabled || row.WebhookURL != url {
		t.Fatalf("patch = %+v, %v", row, err)
	}
	if fs.Notification.SMTPPassword != "s3cret" {
		t.Error("unrelated patch must not zero the stored SMTP password")
	}

	fs.FailOn("GetNotificationSettings", errors.New("db down"))
	if _, err := h.NotificationSettings(ctx); err == nil {
		t.Error("get must surface store error")
	}
	if _, err := h.UpdateNotificationSettings(ctx, &NotificationSettingsPatch{}); err == nil {
		t.Error("patch must surface store error")
	}
}

func TestUpdateNotificationSettings_Validation(t *testing.T) {
	ctx := context.Background()
	on, bad, empty := true, "not a url", ""
	cases := []struct {
		name  string
		patch *NotificationSettingsPatch
	}{
		{"webhook enabled with invalid url", &NotificationSettingsPatch{WebhookEnabled: &on, WebhookURL: &bad}},
		{"smtp enabled without host", &NotificationSettingsPatch{SMTPEnabled: &on, SMTPFrom: &bad}},
		{"smtp enabled without from", &NotificationSettingsPatch{SMTPEnabled: &on, SMTPHost: &bad, SMTPFrom: &empty}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := &storefake.FakeStore{}
			var ve *ValidationError
			if _, err := notifHandler(fs).UpdateNotificationSettings(ctx, tc.patch); !errors.As(err, &ve) {
				t.Errorf("err = %v, want ValidationError", err)
			}
			for _, c := range fs.Calls() {
				if c == "SaveNotificationSettings" {
					t.Error("invalid settings must not be saved")
				}
			}
		})
	}
	t.Run("save error", func(t *testing.T) {
		fs := &storefake.FakeStore{}
		fs.FailOn("SaveNotificationSettings", errors.New("write failed"))
		if _, err := notifHandler(fs).UpdateNotificationSettings(ctx, &NotificationSettingsPatch{}); err == nil {
			t.Error("want error")
		}
	})
}

func TestAuditNotificationsSave_WritesPrefixedEntry(t *testing.T) {
	fs := &storefake.FakeStore{}
	h := notifHandler(fs)
	h.AuditNotificationsSave(nil, "alice")
	h.AuditNotificationsSave(httptest.NewRequest("GET", "/", nil), "")
	if len(fs.AuthLogs()) != 0 {
		t.Fatal("nil request or empty user must not log")
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.1.2.3:4444"
	h.AuditNotificationsSave(r, "alice")
	logs := fs.AuthLogs()
	if len(logs) != 1 || logs[0].IP != "10.1.2.3" || logs[0].Reason != auditPrefix+"notifications.save (api)" {
		t.Errorf("audit = %+v", logs)
	}
}

type webhookCapture struct {
	srv    *httptest.Server
	hits   atomic.Int32
	status int
	last   notificationPayload
	ua     string
}

func newWebhook(t *testing.T, status int) *webhookCapture {
	t.Helper()
	w := &webhookCapture{status: status}
	w.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&w.last)
		w.ua = r.Header.Get("User-Agent")
		w.hits.Add(1)
		rw.WriteHeader(w.status)
	}))
	t.Cleanup(w.srv.Close)
	return w
}

func TestSendTestNotification(t *testing.T) {
	ctx := context.Background()

	t.Run("not configured", func(t *testing.T) {
		fs := &storefake.FakeStore{}
		if err := notifHandler(fs).SendTestNotification(ctx, "1.2.3.4"); !errors.Is(err, ErrWebhookNotConfigured) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("store error", func(t *testing.T) {
		fs := &storefake.FakeStore{}
		fs.FailOn("GetNotificationSettings", errors.New("db down"))
		if err := notifHandler(fs).SendTestNotification(ctx, ""); err == nil || errors.Is(err, ErrWebhookNotConfigured) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("delivers payload and logs success", func(t *testing.T) {
		w := newWebhook(t, 204)
		fs := &storefake.FakeStore{Notification: &models.NotificationSettings{WebhookEnabled: true, WebhookURL: w.srv.URL}}
		h := notifHandler(fs)
		fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		h.SetClock(clock.NewFake(fixed))

		if err := h.SendTestNotification(ctx, "9.9.9.9"); err != nil {
			t.Fatal(err)
		}
		if w.hits.Load() != 1 || w.last.Type != "system.test" || w.last.Meta["remote_addr"] != "9.9.9.9" ||
			!w.last.Timestamp.Equal(fixed) || w.last.Source != "certharbor" || w.ua != "certharbor/"+Version {
			t.Errorf("payload = %+v ua=%q", w.last, w.ua)
		}
		if len(fs.NotifyLogs) != 1 || !fs.NotifyLogs[0].Success {
			t.Errorf("logs = %+v", fs.NotifyLogs)
		}
	})
	t.Run("non-2xx is logged as failure", func(t *testing.T) {
		w := newWebhook(t, 500)
		fs := &storefake.FakeStore{Notification: &models.NotificationSettings{WebhookEnabled: true, WebhookURL: w.srv.URL}}
		err := notifHandler(fs).SendTestNotification(ctx, "")
		if err == nil || !strings.Contains(err.Error(), "HTTP 500") {
			t.Errorf("err = %v", err)
		}
		if len(fs.NotifyLogs) != 1 || fs.NotifyLogs[0].Success || !strings.Contains(fs.NotifyLogs[0].Error, "500") {
			t.Errorf("logs = %+v", fs.NotifyLogs)
		}
	})
	t.Run("unreachable webhook is logged as failure", func(t *testing.T) {
		w := newWebhook(t, 200)
		url := w.srv.URL
		w.srv.Close()
		fs := &storefake.FakeStore{Notification: &models.NotificationSettings{WebhookEnabled: true, WebhookURL: url}}
		if err := notifHandler(fs).SendTestNotification(ctx, ""); err == nil {
			t.Fatal("want transport error")
		}
		if len(fs.NotifyLogs) != 1 || fs.NotifyLogs[0].Success || fs.NotifyLogs[0].Error == "" {
			t.Errorf("logs = %+v", fs.NotifyLogs)
		}
	})
}

func TestSendNotification_FiltersByEventTypeAndDedupes(t *testing.T) {
	ctx := context.Background()
	w := newWebhook(t, 200)
	fs := &storefake.FakeStore{Notification: &models.NotificationSettings{
		WebhookEnabled: true, WebhookURL: w.srv.URL, NotifyExpiry: false, NotifyFailures: true, NotifyAuthBurst: false,
	}}
	h := notifHandler(fs)

	send := func(key, typ string) {
		t.Helper()
		if err := h.sendNotification(ctx, key, typ, "info", "t", "m", nil); err != nil {
			t.Fatal(err)
		}
	}
	send("", "certificate.expiring")     // expiry notifications are off
	send("", "auth.burst")               // auth burst is off
	send("", "certificate.renew_failed") // failures are on
	send("k1", "system.other")           // default allow
	send("k1", "system.other")           // same event key: deduped
	if got := w.hits.Load(); got != 2 {
		t.Errorf("webhook hits = %d, want 2", got)
	}
}

func TestSendNotification_SkippedWhenDisabledOrStoreFails(t *testing.T) {
	ctx := context.Background()
	w := newWebhook(t, 200)
	off := &storefake.FakeStore{Notification: &models.NotificationSettings{WebhookEnabled: false, WebhookURL: w.srv.URL}}
	if err := notifHandler(off).sendNotification(ctx, "", "x", "info", "t", "m", nil); err != nil || w.hits.Load() != 0 {
		t.Errorf("disabled webhook: err=%v hits=%d", err, w.hits.Load())
	}
	blank := &storefake.FakeStore{Notification: &models.NotificationSettings{WebhookEnabled: true, WebhookURL: "  "}}
	if err := notifHandler(blank).sendNotification(ctx, "", "x", "info", "t", "m", nil); err != nil {
		t.Errorf("blank url: %v", err)
	}
	bad := &storefake.FakeStore{Notification: &models.NotificationSettings{WebhookEnabled: true, WebhookURL: "http://bad host/\x7f"}}
	if err := notifHandler(bad).sendNotification(ctx, "", "x", "info", "t", "m", nil); err == nil {
		t.Error("unparseable url must error")
	}
	fail := &storefake.FakeStore{}
	fail.FailOn("GetNotificationSettings", errors.New("db down"))
	if err := notifHandler(fail).sendNotification(ctx, "", "x", "info", "t", "m", nil); err == nil {
		t.Error("store error must surface")
	}
}

func TestNotifyAsync_DeliversInBackgroundAndIsNoopWithoutStore(t *testing.T) {
	w := newWebhook(t, 200)
	fs := &storefake.FakeStore{Notification: &models.NotificationSettings{WebhookEnabled: true, WebhookURL: w.srv.URL}}
	notifHandler(fs).notifyAsync("", "system.event", "info", "t", "m", map[string]string{"k": "v"})
	waitFor(t, "async delivery", func() bool { return w.hits.Load() == 1 })
	if w.last.Meta["k"] != "v" {
		t.Errorf("meta = %v", w.last.Meta)
	}

	// No store and no db: nothing to read settings from, so nothing launches.
	newMinimalHandler(&config.Config{}).notifyAsync("", "system.event", "info", "t", "m", nil)

	// A failing delivery is logged, not fatal.
	bad := newWebhook(t, 500)
	fs2 := &storefake.FakeStore{Notification: &models.NotificationSettings{WebhookEnabled: true, WebhookURL: bad.srv.URL}}
	notifHandler(fs2).notifyAsync("", "system.event", "info", "t", "m", nil)
	waitFor(t, "failed delivery", func() bool { return bad.hits.Load() == 1 })
}

func TestCheckExpiringCertificates_NotifiesOncePerCertWindow(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	soon, far, past := now.Add(5*24*time.Hour), now.Add(90*24*time.Hour), now.Add(-time.Hour)
	w := newWebhook(t, 200)
	fs := &storefake.FakeStore{
		Notification: &models.NotificationSettings{WebhookEnabled: true, WebhookURL: w.srv.URL, NotifyExpiry: true, ExpiryDays: 30},
		Certs: map[int]*models.Certificate{
			1: {ID: 1, Name: "soon", Domain: "soon.example.com", Status: "active", ExpiresAt: &soon},
			2: {ID: 2, Name: "far", Domain: "far.example.com", Status: "active", ExpiresAt: &far},
			3: {ID: 3, Name: "gone", Domain: "gone.example.com", Status: "active", ExpiresAt: &past},
			4: {ID: 4, Name: "revoked", Domain: "r.example.com", Status: "revoked", ExpiresAt: &soon},
			5: {ID: 5, Name: "noexp", Domain: "n.example.com", Status: "active"},
		},
	}
	h := notifHandler(fs)
	h.SetClock(clock.NewFake(now))

	h.checkExpiringCertificates(ctx)
	h.checkExpiringCertificates(ctx) // second run in the same window must not re-notify

	if w.hits.Load() != 1 {
		t.Fatalf("hits = %d, want exactly 1 (only the in-window active cert, once)", w.hits.Load())
	}
	if w.last.Type != "certificate.expiring" || w.last.Meta["domain"] != "soon.example.com" || w.last.Meta["id"] != "1" {
		t.Errorf("payload = %+v", w.last)
	}
	if want := "cert-expiry:1:" + soon.Format("2006-01-02"); len(fs.NotifyLogs) != 1 || fs.NotifyLogs[0].EventKey != want {
		t.Errorf("logs = %+v want key %s", fs.NotifyLogs, want)
	}
}

func TestCheckExpiringCertificates_NoopWhenOffOrStoreFails(t *testing.T) {
	ctx := context.Background()
	w := newWebhook(t, 200)
	exp := time.Now().Add(time.Hour)
	seed := func(n *models.NotificationSettings) *storefake.FakeStore {
		return &storefake.FakeStore{Notification: n, Certs: map[int]*models.Certificate{1: {ID: 1, Status: "active", ExpiresAt: &exp}}}
	}
	for name, st := range map[string]*storefake.FakeStore{
		"expiry off": seed(&models.NotificationSettings{WebhookEnabled: true, WebhookURL: w.srv.URL, NotifyExpiry: false, ExpiryDays: 30}),
		"zero days":  seed(&models.NotificationSettings{WebhookEnabled: true, WebhookURL: w.srv.URL, NotifyExpiry: true}),
	} {
		notifHandler(st).checkExpiringCertificates(ctx)
		if w.hits.Load() != 0 {
			t.Errorf("%s: webhook fired", name)
		}
	}
	a := seed(&models.NotificationSettings{WebhookEnabled: true, WebhookURL: w.srv.URL, NotifyExpiry: true, ExpiryDays: 30})
	a.FailOn("GetNotificationSettings", errors.New("db"))
	notifHandler(a).checkExpiringCertificates(ctx)
	b := seed(&models.NotificationSettings{WebhookEnabled: true, WebhookURL: w.srv.URL, NotifyExpiry: true, ExpiryDays: 30})
	b.FailOn("GetCerts", errors.New("db"))
	notifHandler(b).checkExpiringCertificates(ctx)
	if w.hits.Load() != 0 {
		t.Error("store failures must not notify")
	}
}

func TestStartNotificationWorker_RunsInitialCheck(t *testing.T) {
	ctx := context.Background()
	_ = ctx
	w := newWebhook(t, 200)
	exp := time.Now().Add(24 * time.Hour)
	fs := &storefake.FakeStore{
		Notification: &models.NotificationSettings{WebhookEnabled: true, WebhookURL: w.srv.URL, NotifyExpiry: true, ExpiryDays: 7},
		Certs:        map[int]*models.Certificate{1: {ID: 1, Name: "n", Domain: "d", Status: "active", ExpiresAt: &exp}},
	}
	notifHandler(fs).StartNotificationWorker()
	waitFor(t, "initial expiry sweep", func() bool { return w.hits.Load() == 1 })
}

// ─── acme_renewer.go ──────────────────────────────────────────────────────────

func TestRunRenewal_FallsBackToSettingsAndNotifiesOnFailure(t *testing.T) {
	w := newWebhook(t, 200)
	fs := &storefake.FakeStore{
		ACMECertsDue: []*models.ACMECertificate{{ID: 1, Domain: "a.example.com"}},
		ACMESettings: &models.ACMESettings{Email: "default@example.com", Provider: "cloudflare", CFToken: "t"},
		Notification: &models.NotificationSettings{WebhookEnabled: true, WebhookURL: w.srv.URL, NotifyFailures: true},
	}
	iss := &testutil.FakeIssuer{Err: errors.New("acme down")}

	renewalHandler(fs, iss).runRenewal()

	calls := iss.Calls()
	if len(calls) != 1 || calls[0].Email != "default@example.com" || calls[0].Provider != "cloudflare" {
		t.Errorf("issuer calls = %+v", calls)
	}
	waitFor(t, "failure notification", func() bool { return w.hits.Load() == 1 })
	if w.last.Type != "certificate.renew_failed" || w.last.Meta["domain"] != "a.example.com" {
		t.Errorf("payload = %+v", w.last)
	}
	logs := fs.ACMELogs()
	if len(logs) < 2 || logs[len(logs)-1].Action != "error" || !strings.Contains(logs[len(logs)-1].Message, "acme down") {
		t.Errorf("acme logs = %+v", logs)
	}
}

func TestRunRenewal_NothingDueAndSettingsError(t *testing.T) {
	iss := &testutil.FakeIssuer{}
	renewalHandler(&storefake.FakeStore{}, iss).runRenewal()

	fs := &storefake.FakeStore{ACMECertsDue: []*models.ACMECertificate{{ID: 1, Domain: "a.example.com"}}}
	fs.FailOn("GetACMESettings", errors.New("db down"))
	renewalHandler(fs, iss).runRenewal()

	if len(iss.Calls()) != 0 {
		t.Error("issuer must not run without work or settings")
	}
}

func TestRunRenewal_StoreWriteFailuresDoNotAbortTheLoop(t *testing.T) {
	issued := time.Now()
	fs := &storefake.FakeStore{
		ACMECertsDue: []*models.ACMECertificate{{ID: 1, Domain: "a.example.com"}, {ID: 2, Domain: "b.example.com"}},
	}
	fs.FailOn("UpdateACMECertPaths", errors.New("write failed"))
	iss := &testutil.FakeIssuer{Result: nil}
	_ = issued
	iss.Err = errors.New("first fails")
	fs.FailOn("UpdateACMECertStatus", errors.New("status write failed"))

	renewalHandler(fs, iss).runRenewal()

	if n := len(iss.Calls()); n != 2 {
		t.Errorf("issuer calls = %d, want 2: one failing cert must not stop the next", n)
	}
}

func TestStartRenewer_LaunchesPanicSafeLoop(t *testing.T) {
	// The loop sleeps five minutes before its first pass, so only launching it
	// and returning promptly is observable without a clock seam on time.Sleep.
	done := make(chan struct{})
	go func() {
		renewalHandler(&storefake.FakeStore{}, &testutil.FakeIssuer{}).StartRenewer()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("StartRenewer must return immediately")
	}
}

// ─── admin_console.go ─────────────────────────────────────────────────────────

func consoleHandler(t *testing.T) (*Handler, *storefake.FakeStore) {
	t.Helper()
	dir := t.TempDir()
	prev := adminConsoleDir
	adminConsoleDir = dir
	t.Cleanup(func() { adminConsoleDir = prev })
	fs := &storefake.FakeStore{Users: map[int]*models.User{1: {ID: 1, Username: "root", Role: "admin"}}}
	h := newMinimalHandler(&config.Config{DatabaseURL: "postgres://u:pw@db.internal:6543/app"})
	h.SetStore(fs)
	return h, fs
}

func TestListAdminConsoleCommands_NeverExposesArgs(t *testing.T) {
	h, _ := consoleHandler(t)
	cmds := h.ListAdminConsoleCommands()
	if len(cmds) != len(adminConsoleCommands(h.cfg)) || len(cmds) == 0 {
		t.Fatalf("cmds = %d", len(cmds))
	}
	b, _ := json.Marshal(cmds)
	for _, leak := range []string{"db.internal", "6543", "pw", "pg_isready"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("listing leaks %q: %s", leak, b)
		}
	}
}

func TestRunAdminConsoleCommand_UnknownIsDeniedAndAudited(t *testing.T) {
	h, fs := consoleHandler(t)
	useFakeExec(t, &fakeExec{})
	r := sessionRequest(t, h, 1, "root", "admin")

	res, err := h.RunAdminConsoleCommand(context.Background(), r, "rm -rf /")
	if !errors.Is(err, ErrUnknownAdminConsoleCommand) || res != nil {
		t.Fatalf("res=%v err=%v", res, err)
	}
	logs := fs.AuthLogs()
	if len(logs) != 1 || logs[0].Reason != auditPrefix+"console.denied command_id=rm -rf /" {
		t.Errorf("audit = %+v", logs)
	}
}

func TestRunAdminConsoleCommand_ExecPathSuccessFailureAndAudit(t *testing.T) {
	h, fs := consoleHandler(t)
	r := sessionRequest(t, h, 1, "root", "admin")

	fx := &fakeExec{stdout: "Tue Jan  1 00:00:00 UTC 2030\n"}
	useFakeExec(t, fx)
	res, err := h.RunAdminConsoleCommand(context.Background(), r, "system.date")
	if err != nil || !res.Success || res.ExitCode != 0 || res.Output != "Tue Jan  1 00:00:00 UTC 2030" || res.CommandLine != "date" {
		t.Fatalf("success = %+v, %v", res, err)
	}
	if len(fx.calls) != 1 || fx.calls[0] != "date" {
		t.Errorf("exec calls = %v", fx.calls)
	}
	logs := fs.AuthLogs()
	if len(logs) != 1 || !strings.HasPrefix(logs[0].Reason, auditPrefix+"console.run id=system.date ") ||
		!strings.Contains(logs[0].Reason, "exit=0") {
		t.Errorf("audit = %+v", logs)
	}

	useFakeExec(t, &fakeExec{stderr: "boom\n", exit: 3})
	res, err = h.RunAdminConsoleCommand(context.Background(), r, "system.hostname")
	if err != nil || res.Success || res.ExitCode != 3 || !strings.Contains(res.Output, "boom") {
		t.Errorf("failure = %+v, %v", res, err)
	}

	// pg_isready's command line carries host and user but never the password.
	useFakeExec(t, &fakeExec{})
	res, _ = h.RunAdminConsoleCommand(context.Background(), r, "postgres.ready")
	if res.CommandLine != "pg_isready -h db.internal -p 6543 -U u -d app" || strings.Contains(res.CommandLine, "pw") {
		t.Errorf("pg_isready line = %q", res.CommandLine)
	}
}

func TestRunAdminConsoleCommand_ExecOutputIsTruncatedAndSanitised(t *testing.T) {
	h, _ := consoleHandler(t)
	useFakeExec(t, &fakeExec{stdout: strings.Repeat("x", adminConsoleMaxOut+500) + "\xff"})
	res, err := h.RunAdminConsoleCommand(context.Background(), sessionRequest(t, h, 1, "root", "admin"), "system.processes")
	if err != nil || !res.Truncated || !strings.HasSuffix(res.Output, "[output truncated]") {
		t.Fatalf("res = truncated=%v tail=%q err=%v", res.Truncated, res.Output[len(res.Output)-30:], err)
	}
}

func TestRunAdminConsoleCommand_TimeoutKillsCommand(t *testing.T) {
	h, _ := consoleHandler(t)
	prev := adminConsoleTimeout
	adminConsoleTimeout = 200 * time.Millisecond
	t.Cleanup(func() { adminConsoleTimeout = prev })
	useFakeExec(t, &fakeExec{sleep: true})

	res, err := h.RunAdminConsoleCommand(context.Background(), sessionRequest(t, h, 1, "root", "admin"), "system.date")
	if err != nil || !res.TimedOut || res.Success || res.ExitCode != -1 || !strings.Contains(res.Output, "command timed out") {
		t.Errorf("timeout = %+v, %v", res, err)
	}
}

func TestRunAdminConsoleCommand_NativeCommands(t *testing.T) {
	h, _ := consoleHandler(t)
	r := sessionRequest(t, h, 1, "root", "admin")

	res, err := h.RunAdminConsoleCommand(context.Background(), r, "app.version")
	if err != nil || !res.Success || !strings.Contains(res.Output, "certharbor "+Version) || res.CommandLine != "(native) app.version" {
		t.Errorf("app.version = %+v, %v", res, err)
	}

	h.SetCAClient(&testutil.FakeCA{})
	res, _ = h.RunAdminConsoleCommand(context.Background(), r, "ca.health")
	if !res.Success || res.Output != "ok" {
		t.Errorf("healthy ca = %+v", res)
	}
	h.SetCAClient(&testutil.FakeCA{HealthErr: errors.New("ca down")})
	res, _ = h.RunAdminConsoleCommand(context.Background(), r, "ca.health")
	if res.Success || res.ExitCode != 1 || res.Output != "ca down" {
		t.Errorf("unhealthy ca = %+v", res)
	}
}

func TestCAHealthNativeFn_NilClient(t *testing.T) {
	if _, err := caHealthNativeFn(context.Background(), nil); err == nil {
		t.Error("nil CA client must be reported, not panic")
	}
}

func TestRunNativeAdminConsoleCommand_TruncatesAndHonoursDeadline(t *testing.T) {
	long := &adminConsoleCommand{ID: "x", Native: true, NativeFn: func(context.Context, stepca.CA) (string, error) {
		return strings.Repeat("y", adminConsoleMaxOut+10), nil
	}}
	res := runNativeAdminConsoleCommand(context.Background(), long, nil, time.Now())
	if !res.Truncated || !res.Success {
		t.Errorf("long = truncated=%v success=%v", res.Truncated, res.Success)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	slow := &adminConsoleCommand{ID: "s", Native: true, NativeFn: func(context.Context, stepca.CA) (string, error) {
		return "partial", errors.New("cut off")
	}}
	res = runNativeAdminConsoleCommand(ctx, slow, nil, time.Now())
	if !res.TimedOut || res.ExitCode != -1 || res.Success || !strings.Contains(res.Output, "command timed out") {
		t.Errorf("deadline = %+v", res)
	}
}

// ─── backup.go ────────────────────────────────────────────────────────────────

func backupHandler(t *testing.T, dbURL string) (*Handler, *storefake.FakeStore, string) {
	t.Helper()
	backupDir := filepath.Join(t.TempDir(), "backups")
	fs := &storefake.FakeStore{}
	h := newMinimalHandler(&config.Config{
		DatabaseURL: dbURL, BackupDir: backupDir,
		CertsDir: filepath.Join(t.TempDir(), "certs-missing"), UploadDir: filepath.Join(t.TempDir(), "uploads-missing"),
	})
	h.SetStore(fs)
	h.SetClock(clock.NewFake(time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)))
	return h, fs, backupDir
}

func readBundle(t *testing.T, path string) map[string][]byte {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // G304: path produced by the test
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		out[hdr.Name] = b
	}
}

func TestCreateBackup_PersistsBundleWithDumpAndManifest(t *testing.T) {
	h, _, backupDir := backupHandler(t, "postgres://backup:topsecret@pg.internal:5544/certdb")
	fx := &fakeExec{stdout: "-- fake dump\nCREATE TABLE t();\n"}
	useFakeExec(t, fx)

	rec, err := h.CreateBackup(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !backupIDPattern.MatchString(rec.ID) || rec.SizeBytes <= 0 {
		t.Fatalf("record = %+v", rec)
	}
	if len(fx.calls) != 1 || fx.calls[0] != "pg_dump -h pg.internal -p 5544 -U backup -d certdb --no-owner --no-privileges" {
		t.Errorf("pg_dump argv = %v", fx.calls)
	}
	if strings.Contains(strings.Join(fx.calls, " "), "topsecret") {
		t.Error("password leaked onto the command line")
	}

	path := filepath.Join(backupDir, rec.ID+".tgz")
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("bundle stat = %v, %v (want mode 0600)", info, err)
	}
	files := readBundle(t, path)
	if string(files["postgres-certharbor.sql"]) != "-- fake dump\nCREATE TABLE t();\n" {
		t.Errorf("sql member = %q", files["postgres-certharbor.sql"])
	}
	var m backupManifest
	if err := json.Unmarshal(files["manifest.json"], &m); err != nil {
		t.Fatal(err)
	}
	if m.Format != "certharbor-backup-v1" || m.CreatedAt != "2026-03-04T05:06:07Z" || m.Database["database"] != "certdb" ||
		m.Database["port"] != "5544" {
		t.Errorf("manifest = %+v", m)
	}
	if _, leaked := m.Database["password"]; leaked || strings.Contains(string(files["manifest.json"]), "topsecret") {
		t.Error("manifest must not carry the password")
	}
	var sawPostgres bool
	for _, c := range m.Components {
		if c.Name == "postgres" {
			sawPostgres = c.Status == "ok" && c.SHA256 != "" && c.Size > 0
		}
	}
	if !sawPostgres {
		t.Errorf("components = %+v", m.Components)
	}

	listed, err := h.ListBackups()
	if err != nil || len(listed) != 1 || listed[0].ID != rec.ID {
		t.Errorf("list = %+v, %v", listed, err)
	}
	got, err := h.BackupFilePath(rec.ID)
	if err != nil || got != path {
		t.Errorf("BackupFilePath = %q, %v", got, err)
	}
}

func TestCreateBackup_DumpFailureIsAWarningNotAFailure(t *testing.T) {
	h, _, backupDir := backupHandler(t, "postgres://u:p@h/db")
	useFakeExec(t, &fakeExec{stderr: "pg_dump: connection refused", exit: 1})

	rec, err := h.CreateBackup(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	files := readBundle(t, filepath.Join(backupDir, rec.ID+".tgz"))
	var m backupManifest
	if err := json.Unmarshal(files["manifest.json"], &m); err != nil {
		t.Fatal(err)
	}
	var warned bool
	for _, w := range m.Warnings {
		warned = warned || strings.Contains(w, "postgres dump failed") && strings.Contains(w, "connection refused")
	}
	if !warned {
		t.Errorf("warnings = %v", m.Warnings)
	}
}

func TestCreateBackup_MalformedDatabaseURLReportedInManifest(t *testing.T) {
	h, _, backupDir := backupHandler(t, "mysql://u:p@h/db")
	useFakeExec(t, &fakeExec{})
	rec, err := h.CreateBackup(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var m backupManifest
	if err := json.Unmarshal(readBundle(t, filepath.Join(backupDir, rec.ID+".tgz"))["manifest.json"], &m); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(m.Database["error"], "unsupported database URL scheme") {
		t.Errorf("database = %v", m.Database)
	}
}

func TestCreateBackup_BackupDirNotCreatable(t *testing.T) {
	h, _, _ := backupHandler(t, "postgres://u:p@h/db")
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.cfg.BackupDir = filepath.Join(blocker, "sub")
	useFakeExec(t, &fakeExec{})
	if _, err := h.CreateBackup(context.Background()); err == nil || !strings.Contains(err.Error(), "creating backup directory") {
		t.Errorf("err = %v", err)
	}
}

func TestListBackups_FiltersAndOrdersNewestFirst(t *testing.T) {
	h, _, dir := backupHandler(t, "postgres://u:p@h/db")
	if got, err := h.ListBackups(); err != nil || len(got) != 0 {
		t.Fatalf("missing dir = %v, %v", got, err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "subdir.tgz"), 0o750); err != nil {
		t.Fatal(err)
	}
	old, newer := time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	for name, mt := range map[string]time.Time{"old-1.tgz": old, "new-2.tgz": newer, "bad id.tgz": newer, "notes.txt": newer} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mt, mt); err != nil {
			t.Fatal(err)
		}
	}
	got, err := h.ListBackups()
	if err != nil || len(got) != 2 || got[0].ID != "new-2" || got[1].ID != "old-1" {
		t.Errorf("list = %+v, %v", got, err)
	}

	h.cfg.BackupDir = filepath.Join(dir, "old-1.tgz") // a file, not a directory
	if _, err := h.ListBackups(); err == nil {
		t.Error("non-directory backup dir must error")
	}
}

func TestBackupFilePath_RejectsTraversalAndMissing(t *testing.T) {
	h, _, dir := backupHandler(t, "postgres://u:p@h/db")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "good-1.tgz"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := h.BackupFilePath("good-1"); err != nil || filepath.Base(p) != "good-1.tgz" {
		t.Errorf("good = %q, %v", p, err)
	}
	for _, id := range []string{"../etc/passwd", "a/b", "", "good 1", "missing-1"} {
		if _, err := h.BackupFilePath(id); !IsBackupNotFound(err) {
			t.Errorf("id %q err = %v, want not-found sentinel", id, err)
		}
	}
	if IsBackupNotFound(errors.New("other")) || IsBackupNotFound(nil) {
		t.Error("IsBackupNotFound must only match the sentinel")
	}
}

func TestAuditBackupCreate(t *testing.T) {
	h, fs, _ := backupHandler(t, "postgres://u:p@h/db")
	h.AuditBackupCreate(nil, "alice", "id1")
	h.AuditBackupCreate(httptest.NewRequest("GET", "/", nil), "", "id1")
	if len(fs.AuthLogs()) != 0 {
		t.Fatal("nil request or empty user must not log")
	}
	r := httptest.NewRequest("POST", "/", nil)
	r.RemoteAddr = "192.0.2.1:99"
	h.AuditBackupCreate(r, "alice", "id1")
	logs := fs.AuthLogs()
	if len(logs) != 1 || logs[0].Reason != auditPrefix+"backup.create id=id1" || logs[0].IP != "192.0.2.1" {
		t.Errorf("audit = %+v", logs)
	}
}

func TestParsePostgresURL_Variants(t *testing.T) {
	ok, err := parsePostgresURL("postgresql://u:p%40ss@h.example:15432/db1?sslmode=disable")
	if err != nil || ok.host != "h.example" || ok.port != "15432" || ok.user != "u" || ok.password != "p@ss" || ok.db != "db1" {
		t.Errorf("full = %+v, %v", ok, err)
	}
	if d, _ := parsePostgresURL("postgres://u:p@h/db"); d.port != "5432" {
		t.Errorf("default port = %q", d.port)
	}
	for _, bad := range []string{"http://u:p@h/db", "postgres://h/db", "postgres://u:p@/db", "postgres://u:p@h/", "://bad"} {
		if _, err := parsePostgresURL(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestWriteDirTGZ_ArchivesTreeAndRejectsNonDirs(t *testing.T) {
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "sub", "a.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "out.tgz")
	if err := writeDirTGZ(src, target); err != nil {
		t.Fatal(err)
	}
	got := readBundle(t, target)
	if string(got["sub/a.txt"]) != "hello" {
		t.Errorf("members = %v", got)
	}
	if err := writeDirTGZ(filepath.Join(src, "sub", "a.txt"), target); err == nil {
		t.Error("a file source must be rejected")
	}
	if err := writeDirTGZ(filepath.Join(src, "nope"), target); err == nil {
		t.Error("a missing source must be rejected")
	}
	if err := writeDirTGZ(src, filepath.Join(src, "no", "such", "dir", "out.tgz")); err == nil {
		t.Error("an uncreatable target must error")
	}
}

func TestWriteBundleTGZ_SkipsMissingAndDirectories(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "m.json")
	if err := os.WriteFile(file, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "bundle.tgz")
	if err := writeBundleTGZ(target, []string{file, filepath.Join(dir, "missing"), dir}); err != nil {
		t.Fatal(err)
	}
	got := readBundle(t, target)
	if len(got) != 1 || string(got["m.json"]) != "{}" {
		t.Errorf("members = %v", got)
	}
	if err := writeBundleTGZ(filepath.Join(dir, "no", "such", "x.tgz"), nil); err == nil {
		t.Error("uncreatable target must error")
	}
}

func TestFileStatSHA256AndCopyFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "a")
	if err := os.WriteFile(src, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	size, sum, err := fileStatSHA256(src)
	if err != nil || size != 3 || sum != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Errorf("sha = %d %s %v", size, sum, err)
	}
	if _, _, err := fileStatSHA256(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file must error")
	}
	dst := filepath.Join(dir, "b")
	if err := copyFile(src, dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "abc" { //nolint:gosec // G304: test path
		t.Errorf("copy = %q", b)
	}
	if info, _ := os.Stat(dst); info.Mode().Perm() != 0o600 {
		t.Errorf("copy mode = %v", info.Mode())
	}
	if err := copyFile(filepath.Join(dir, "missing"), dst); err == nil {
		t.Error("missing src must error")
	}
	if err := copyFile(src, filepath.Join(dir, "no", "such", "dst")); err == nil {
		t.Error("uncreatable dst must error")
	}
}

func TestNewBackupID_IsUniqueAndSafe(t *testing.T) {
	a, err1 := newBackupID()
	b, err2 := newBackupID()
	if err1 != nil || err2 != nil || a == b || !backupIDPattern.MatchString(a) {
		t.Errorf("ids = %q %q (%v %v)", a, b, err1, err2)
	}
}
