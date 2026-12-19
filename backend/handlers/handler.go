// Package handlers implements the HTTP handler layer for the Certharbor.
package handlers

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"io/fs"
	"log"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"certharbor/acme"
	"certharbor/config"
	"certharbor/internal/clock"
	datastore "certharbor/internal/store"
	"certharbor/middleware"
	"certharbor/models"
	"certharbor/stepca"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/gorilla/sessions"
	"golang.org/x/oauth2"

	appdb "certharbor/db"
)

// StartedAt records the time the server process started (set in main).
var StartedAt time.Time

// Versioning, overridden via ldflags at build time
var (
	Version   = "0.1.6"
	BuildDate = "2026-05-28"
	GitCommit = "unknown"
)

// Handler holds the application dependencies for all HTTP handlers.
type Handler struct {
	db     *sql.DB
	cfg    *config.Config
	store  *sessions.CookieStore
	auth   AuthStore
	clock  clock.Clock
	mailer Mailer
	issuer acme.Issuer
	data   datastore.Store

	// OIDC fields, non-nil only when cfg.OIDCEnabled is true
	oidcOAuth2Config *oauth2.Config
	oidcVerifier     *gooidc.IDTokenVerifier

	// CA client, lazily constructed and cached on first successful call to
	// caClient(). A construction failure is never cached (see caClient), so a
	// step-ca that isn't up yet at UI boot cannot poison the Handler.
	caMu  sync.Mutex
	ca    stepca.CA
	caErr error
}

// New creates a Handler that reads templates from the filesystem (CWD-relative).
// Prefer NewWithFS in production to embed assets into the binary.
func New(db *sql.DB, cfg *config.Config, store *sessions.CookieStore) *Handler {
	return NewWithFS(db, cfg, store, nil)
}

// NewForSpec builds a Handler usable only for OpenAPI operation registration
// (backend/cmd/openapi, the drift-gate test): db and store are nil and cfg is
// a zero value. Safe because NewWithFS only calls initOIDC when
// cfg.OIDCEnabled is true (unreachable here) and never dereferences db or
// store during construction (D3).
func NewForSpec() *Handler {
	return NewWithFS(nil, &config.Config{}, nil, nil)
}

// SessionCookieName returns this installation's session cookie name. It
// carries the __Host- prefix whenever SESSION_SECURE is on (D6), so it is a
// method rather than a constant.
func (h *Handler) SessionCookieName() string { return middleware.SessionCookieName(h.store) }

// CSRFCookieName returns the readable CSRF cookie's name, prefixed on the
// same condition.
func (h *Handler) CSRFCookieName() string { return middleware.CSRFCookieName(h.store) }

// OIDCCookieName returns the name of the cookie carrying the OIDC round-trip
// state.
func (h *Handler) OIDCCookieName() string { return middleware.OIDCCookieName(h.store) }

// DB exposes the database handle to backend/api, which reads and validates
// sessions directly instead of through the chi middleware chain.
func (h *Handler) DB() *sql.DB { return h.db }

// Store exposes the session store to backend/api.
func (h *Handler) Store() *sessions.CookieStore { return h.store }

// BumpSessionEpoch revokes every session for a user. backend/api must not
// import certharbor/db directly (depguard, Section 2: api/ reaches the
// database only through handlers), so this wraps db.BumpSessionEpoch for
// logout's server-side revocation.
func (h *Handler) BumpSessionEpoch(userID int) error {
	return appdb.BumpSessionEpoch(h.db, userID)
}

// Cfg exposes the loaded configuration to backend/api.
func (h *Handler) Cfg() *config.Config { return h.cfg }

// UserLoader adapts db.GetUserByID to middleware.UserLoader. It lives here
// rather than in api/ so that package can enforce a role without importing
// certharbor/models, which Section 2's depguard allowlist forbids.
func (h *Handler) UserLoader() middleware.UserLoader {
	return func(id int) (*models.User, error) { return appdb.GetUserByID(h.db, id) }
}

// NewWithFS creates a Handler. The assets parameter is retained for caller
// compatibility (main.go's embed.FS, tests passing nil) but is no longer
// consulted: templates were retired in Phase 9 now that the SPA owns the UI.
func NewWithFS(db *sql.DB, cfg *config.Config, store *sessions.CookieStore, assets fs.FS) *Handler {
	_ = assets
	h := &Handler{db: db, cfg: cfg, store: store}
	if cfg.OIDCEnabled {
		h.initOIDC()
	}
	return h
}

// initOIDC discovers the provider and wires up the oauth2 config + token verifier.
// Called only when OIDCEnabled is true.
func (h *Handler) initOIDC() {
	ctx := context.Background()
	provider, err := gooidc.NewProvider(ctx, h.cfg.OIDCIssuerURL)
	if err != nil {
		log.Fatalf("OIDC provider discovery failed for %s: %v", h.cfg.OIDCIssuerURL, err)
	}
	h.oidcOAuth2Config = &oauth2.Config{
		ClientID:     h.cfg.OIDCClientID,
		ClientSecret: h.cfg.OIDCClientSecret,
		RedirectURL:  h.cfg.OIDCRedirectURL,
		Endpoint:     provider.Endpoint(),
		Scopes:       []string{gooidc.ScopeOpenID, "profile", "email", "groups"},
	}
	h.oidcVerifier = provider.Verifier(&gooidc.Config{ClientID: h.cfg.OIDCClientID})
	slog.Info("OIDC enabled", "issuer", h.cfg.OIDCIssuerURL)
}

// SetCAClient injects a CA client, bypassing stepca.New. Tests are the only
// caller: it is how Phase 4's issue/renew/revoke integration tests exercise
// their success path without a real step-ca, the same seam SetAuthStore
// gives the login tests.
func (h *Handler) SetCAClient(c stepca.CA) {
	h.caMu.Lock()
	defer h.caMu.Unlock()
	h.ca = c
	h.caErr = nil
}

// caClient lazily constructs and caches the CA client on first successful
// call. Unlike initOIDC, construction failure is never cached, the next
// call retries from scratch, because step-ca may not have produced its
// root cert yet at UI-container-boot, and this must degrade to a reported
// status (today's /ready behavior), never a fatal boot error (R2).
func (h *Handler) caClient() (stepca.CA, error) {
	h.caMu.Lock()
	defer h.caMu.Unlock()
	if h.ca != nil {
		return h.ca, nil
	}
	c, err := stepca.New(h.cfg)
	if err != nil {
		h.caErr = err
		return nil, err
	}
	h.ca = c
	h.caErr = nil
	return h.ca, nil
}

func (h *Handler) sess(r *http.Request) *sessions.Session {
	s, err := h.store.Get(r, h.SessionCookieName())
	if err != nil {
		slog.Warn("session decode failed", "remote", r.RemoteAddr, "host", r.Host, "path", r.URL.Path, "err", err)
	}
	return s
}

// oidcSession is the separate Lax cookie carrying the whole OIDC round-trip
// state (D6, 5.3).
//
// It exists because the session cookie is SameSite=Strict, and the browser
// will not send a Strict cookie on the cross-site navigation back from the
// identity provider. Keeping state, nonce and verifier in the session would
// therefore fail every callback with a state mismatch. MaxAge is 300s: the
// values are one-time and a round trip that takes longer than five minutes
// has failed.
func (h *Handler) oidcSession(r *http.Request) *sessions.Session {
	s, err := h.store.Get(r, h.OIDCCookieName())
	if err != nil {
		slog.Warn("oidc cookie decode failed", "host", r.Host, "path", r.URL.Path, "err", err)
	}
	s.Options = &sessions.Options{
		Path:     "/",
		MaxAge:   300,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   h.store.Options.Secure,
	}
	return s
}

// clearOIDCSession expires the round-trip cookie. The values are one-time, so
// they are dropped as soon as the callback has read them rather than being
// left to age out.
func (h *Handler) clearOIDCSession(w http.ResponseWriter, r *http.Request, s *sessions.Session) {
	s.Options.MaxAge = -1
	s.Values = map[interface{}]interface{}{}
	_ = s.Save(r, w)
}

// SetCSRFCookie writes the readable half of the session-bound CSRF pair
// (5.4): same value as the session's csrf_token, same MaxAge, but readable by
// JavaScript so the SPA can echo it in X-CSRF-Token. HttpOnly:false is the
// point of it, not an oversight.
//
// The cookie is transport, never the comparand: the server compares the
// header against the value inside the encrypted session, which is the
// session-bound variant and needs no separate signing (D6).
func (h *Handler) SetCSRFCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure mirrors the store (SESSION_SECURE), a runtime value; HttpOnly:false is deliberate (5.4)
		Name:     h.CSRFCookieName(),
		Value:    token,
		Path:     "/",
		MaxAge:   h.store.Options.MaxAge,
		Secure:   h.store.Options.Secure,
		SameSite: http.SameSiteStrictMode,
		HttpOnly: false,
	})
}

func (h *Handler) sessionInfo(r *http.Request) *models.SessionInfo {
	s := h.sess(r)
	id, _ := s.Values["user_id"].(int)
	username, _ := s.Values["username"].(string)
	role, _ := s.Values["role"].(string)
	theme := "dark"
	if id > 0 {
		if u, err := appdb.GetUserByID(h.db, id); err == nil && u != nil && u.Theme != "" {
			theme = u.Theme
		}
	}
	return &models.SessionInfo{UserID: id, Username: username, Role: role, Theme: theme}
}

func (h *Handler) csrfOK(r *http.Request) bool {
	s := h.sess(r)
	token := r.FormValue("csrf_token")
	sess, _ := s.Values["csrf_token"].(string)
	// Guard against empty tokens before the constant-time comparison so an
	// empty session token cannot be matched by an empty form value.
	return token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(sess)) == 1
}
