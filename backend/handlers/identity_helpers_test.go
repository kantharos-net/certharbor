package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"certharbor/config"
	"certharbor/internal/testutil/storefake"
	"certharbor/models"
	"certharbor/security"

	"github.com/gorilla/sessions"
)

var errBoom = errors.New("boom")

var (
	hashMu    sync.Mutex
	hashCache = map[string]string{}
)

// cachedHash bcrypts each distinct test password once: hashing at the default
// cost under -race is the dominant cost of this suite.
func cachedHash(pw string) string {
	hashMu.Lock()
	defer hashMu.Unlock()
	if h, ok := hashCache[pw]; ok {
		return h
	}
	h := security.HashPassword(pw)
	hashCache[pw] = h
	return h
}

var testIPSeq atomic.Int32

// fakeAuth adapts the in-memory store to the narrower AuthStore the login flow uses.
type fakeAuth struct{ st *storefake.FakeStore }

func (a fakeAuth) UserByUsername(n string) (*models.User, error) { return a.st.GetUserByUsername(n) }
func (a fakeAuth) UserByID(id int) (*models.User, error)         { return a.st.GetUserByID(id) }
func (a fakeAuth) LogAuth(u, ip string, ok bool, reason string) error {
	return a.st.LogAuth(u, ip, ok, reason)
}
func (a fakeAuth) SetPasswordHash(id int, hash string) error {
	return a.st.UpdateUserPassword(id, hash)
}
func (a fakeAuth) UnusedRecoveryCodes(id int) (map[int]string, error) {
	return a.st.GetUnusedRecoveryCodes(id)
}
func (a fakeAuth) UseRecoveryCode(id int) error { return a.st.UseRecoveryCode(id) }
func (a fakeAuth) TOTPLastStep(ctx context.Context, id int) (int64, error) {
	return a.st.GetTOTPLastStep(ctx, id)
}
func (a fakeAuth) SetTOTPLastStep(ctx context.Context, id int, s int64) error {
	return a.st.SetTOTPLastStep(ctx, id, s)
}

// identityHandler is a Handler backed entirely by the in-memory store.
func identityHandler(cfg *config.Config) (*Handler, *storefake.FakeStore) {
	if cfg == nil {
		cfg = &config.Config{LocalLoginEnabled: true}
	}
	st := &storefake.FakeStore{Users: map[int]*models.User{}}
	h := &Handler{cfg: cfg, store: testStore()}
	h.SetStore(st)
	h.SetAuthStore(fakeAuth{st})
	return h, st
}

// addUser seeds an active user with the given plaintext password.
func addUser(st *storefake.FakeStore, id int, name, role, password string) *models.User {
	u := &models.User{ID: id, Username: name, Role: role, IsActive: true, PasswordHash: cachedHash(password)}
	st.Users[id] = u
	return u
}

// uniqueIP returns a fresh remote address per call so the process-global rate
// limiter never leaks state between tests.
func uniqueIP(t *testing.T) string {
	t.Helper()
	n := testIPSeq.Add(1)
	ip := "198.51.100." + itoa(int(n))
	t.Cleanup(func() { security.RL.Clear(ip) })
	return ip
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// reqFrom builds a request whose RemoteAddr carries ip plus a port.
func reqFrom(ip string, cookies ...*http.Cookie) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", nil)
	r.RemoteAddr = ip + ":4321"
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}

// cookiesFor encodes values into a session cookie named name.
func cookiesFor(t *testing.T, store *sessions.CookieStore, name string, values map[interface{}]interface{}) []*http.Cookie {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	rr := httptest.NewRecorder()
	s, _ := store.New(req, name)
	for k, v := range values {
		s.Values[k] = v
	}
	if err := s.Save(req, rr); err != nil {
		t.Fatalf("save session: %v", err)
	}
	return rr.Result().Cookies()
}

// sessionFrom decodes the session cookie the recorder wrote.
func sessionFrom(t *testing.T, h *Handler, rr *httptest.ResponseRecorder, name string) *sessions.Session {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	for _, c := range rr.Result().Cookies() {
		req.AddCookie(c)
	}
	s, err := h.store.Get(req, name)
	if err != nil {
		t.Fatalf("decode session: %v", err)
	}
	return s
}

// auditReasons returns every LogAuth reason recorded so far.
func auditReasons(st *storefake.FakeStore) []string {
	var out []string
	for _, e := range st.AuthLogs() {
		out = append(out, e.Reason)
	}
	return out
}

// wantAudit fails unless exactly one recorded reason equals want.
func wantAudit(t *testing.T, st *storefake.FakeStore, want string) storefake.AuthLogEntry {
	t.Helper()
	var hit []storefake.AuthLogEntry
	for _, e := range st.AuthLogs() {
		if e.Reason == want {
			hit = append(hit, e)
		}
	}
	if len(hit) != 1 {
		t.Fatalf("want exactly one audit %q, got %d in %q", want, len(hit), auditReasons(st))
	}
	return hit[0]
}

func hasCall(st *storefake.FakeStore, method string) bool {
	for _, c := range st.Calls() {
		if c == method {
			return true
		}
	}
	return false
}

func isValidation(err error) bool {
	var ve *ValidationError
	return errors.As(err, &ve)
}

func mustContain(t *testing.T, got, sub string) {
	t.Helper()
	if !strings.Contains(got, sub) {
		t.Fatalf("%q does not contain %q", got, sub)
	}
}
