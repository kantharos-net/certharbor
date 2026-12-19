package handlers

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"certharbor/config"
	appdb "certharbor/db"
	"certharbor/internal/testutil/storefake"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	gojose "github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"
)

// oidcIdP is a minimal identity provider whose next token response is set per test.
type oidcIdP struct {
	srv   *httptest.Server
	key   *rsa.PrivateKey
	mu    sync.Mutex
	token func() (int, map[string]interface{})
}

func newIdP(t *testing.T) *oidcIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &oidcIdP{key: key}
	mux := http.NewServeMux()
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	iss := p.srv.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"issuer": iss, "authorization_endpoint": iss + "/auth", "token_endpoint": iss + "/token",
			"jwks_uri": iss + "/keys", "response_types_supported": []string{"code"},
			"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(gojose.JSONWebKeySet{Keys: []gojose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		p.mu.Lock()
		fn := p.token
		p.mu.Unlock()
		status, body := fn()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	})
	return p
}

func (p *oidcIdP) issue(t *testing.T, claims map[string]interface{}) string {
	t.Helper()
	sig, err := gojose.NewSigner(gojose.SigningKey{Algorithm: gojose.RS256, Key: p.key},
		(&gojose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	base := map[string]interface{}{
		"iss": p.srv.URL, "aud": []string{"test-client"},
		"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
	}
	for k, v := range claims {
		base[k] = v
	}
	raw, err := josejwt.Signed(sig).Claims(base).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (p *oidcIdP) respondWith(idToken string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.token = func() (int, map[string]interface{}) {
		return 200, map[string]interface{}{"access_token": "a", "token_type": "Bearer", "id_token": idToken}
	}
}

func oidcHandler(t *testing.T, p *oidcIdP, mutate func(*config.Config)) (*Handler, *storefake.FakeStore) {
	t.Helper()
	cfg := testConfig(p.srv.URL)
	if mutate != nil {
		mutate(cfg)
	}
	h, st := identityHandler(cfg)
	prov, err := gooidc.NewProvider(context.Background(), p.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	h.oidcOAuth2Config = &oauth2.Config{
		ClientID: cfg.OIDCClientID, ClientSecret: cfg.OIDCClientSecret, RedirectURL: cfg.OIDCRedirectURL,
		Endpoint: prov.Endpoint(), Scopes: []string{gooidc.ScopeOpenID, "profile", "email", "groups"},
	}
	h.oidcVerifier = prov.Verifier(&gooidc.Config{ClientID: cfg.OIDCClientID})
	return h, st
}

// callback runs OIDCCallback with a stored round-trip state of state/nonce.
func callback(t *testing.T, h *Handler, queryState string) *httptest.ResponseRecorder {
	t.Helper()
	cookies := cookiesFor(t, h.store, h.OIDCCookieName(), map[interface{}]interface{}{
		"oidc_state": "st", "oidc_nonce": "nonce-1", "oidc_verifier": "verifier",
	})
	req := reqFrom("203.0.113.20", cookies...)
	req.Method = http.MethodGet
	req.URL = &url.URL{Path: "/auth/oidc/callback", RawQuery: "code=c&state=" + queryState}
	rr := httptest.NewRecorder()
	h.OIDCCallback(rr, req)
	return rr
}

func wantRedirect(t *testing.T, rr *httptest.ResponseRecorder, loc string) {
	t.Helper()
	if rr.Code != http.StatusFound || rr.Header().Get("Location") != loc {
		t.Fatalf("got %d -> %q, want 302 -> %q", rr.Code, rr.Header().Get("Location"), loc)
	}
}

func TestOIDC_DisabledReturns404(t *testing.T) {
	h, _ := identityHandler(&config.Config{})
	for name, fn := range map[string]func(http.ResponseWriter, *http.Request){"login": h.OIDCLogin, "callback": h.OIDCCallback} {
		rr := httptest.NewRecorder()
		fn(rr, reqFrom("203.0.113.20"))
		if rr.Code != http.StatusNotFound {
			t.Errorf("%s: %d", name, rr.Code)
		}
	}
}

func TestOIDCLogin_RedirectsWithPKCEAndParksState(t *testing.T) {
	p := newIdP(t)
	h, _ := oidcHandler(t, p, nil)
	rr := httptest.NewRecorder()
	h.OIDCLogin(rr, reqFrom("203.0.113.20"))
	if rr.Code != http.StatusFound {
		t.Fatalf("status %d", rr.Code)
	}
	loc, _ := url.Parse(rr.Header().Get("Location"))
	q := loc.Query()
	if !strings.HasPrefix(loc.String(), p.srv.URL+"/auth") || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("client_id") != "test-client" {
		t.Fatalf("authorization URL = %s", loc)
	}
	s := sessionFrom(t, h, rr, h.OIDCCookieName())
	if s.Values["oidc_state"] != q.Get("state") || s.Values["oidc_nonce"] != q.Get("nonce") || s.Values["oidc_verifier"] == "" {
		t.Fatalf("parked values %v do not match URL %v", s.Values, q)
	}
	var lax bool
	for _, c := range rr.Result().Cookies() {
		if c.Name == h.OIDCCookieName() && c.SameSite == http.SameSiteLaxMode && c.MaxAge == 300 {
			lax = true
		}
	}
	if !lax {
		t.Fatal("round-trip cookie must be Lax with a 300s life so it survives the provider redirect")
	}
}

func TestOIDCCallback_FailurePaths(t *testing.T) {
	p := newIdP(t)
	good := map[string]interface{}{"sub": "s1", "preferred_username": "olivia", "nonce": "nonce-1", "groups": []string{"admins"}}

	cases := []struct {
		name     string
		prepare  func(t *testing.T, h *Handler, st *storefake.FakeStore)
		state    string
		loc      string
		audit    string
		wantUser bool
	}{
		{"state mismatch", func(*testing.T, *Handler, *storefake.FakeStore) { p.respondWith(p.issue(t, good)) }, "other", "/login?error=auth_failed", "OIDC callback: state mismatch", false},
		{"token exchange fails", func(*testing.T, *Handler, *storefake.FakeStore) {
			p.mu.Lock()
			p.token = func() (int, map[string]interface{}) { return 400, map[string]interface{}{"error": "invalid_grant"} }
			p.mu.Unlock()
		}, "st", "/login?error=auth_failed", "OIDC token exchange failed", false},
		{"no id_token", func(*testing.T, *Handler, *storefake.FakeStore) {
			p.mu.Lock()
			p.token = func() (int, map[string]interface{}) {
				return 200, map[string]interface{}{"access_token": "a", "token_type": "Bearer"}
			}
			p.mu.Unlock()
		}, "st", "/login?error=auth_failed", "OIDC: no id_token in response", false},
		{"id_token fails verification", func(t *testing.T, _ *Handler, _ *storefake.FakeStore) {
			p.respondWith(p.issue(t, map[string]interface{}{"sub": "s1", "nonce": "nonce-1", "aud": []string{"someone-else"}}))
		}, "st", "/login?error=auth_failed", "OIDC id_token verification failed", false},
		{"nonce mismatch", func(t *testing.T, _ *Handler, _ *storefake.FakeStore) {
			p.respondWith(p.issue(t, map[string]interface{}{"sub": "s1", "nonce": "replayed"}))
		}, "st", "/login?error=auth_failed", "OIDC nonce mismatch", false},
		{"no matching group and no default role", func(t *testing.T, _ *Handler, _ *storefake.FakeStore) {
			p.respondWith(p.issue(t, map[string]interface{}{"sub": "s1", "preferred_username": "olivia", "nonce": "nonce-1", "groups": []string{"strangers"}}))
		}, "st", "/login?error=denied", "OIDC: no matching group, access denied", false},
		{"username collides with a local account", func(t *testing.T, _ *Handler, st *storefake.FakeStore) {
			p.respondWith(p.issue(t, good))
			st.FailOn("UpsertOIDCUser", appdb.ErrOIDCLocalUser)
		}, "st", "/login?error=denied", "OIDC: username collides with a local account", false},
		{"upsert fails", func(t *testing.T, _ *Handler, st *storefake.FakeStore) {
			p.respondWith(p.issue(t, good))
			st.FailOn("UpsertOIDCUser", errBoom)
		}, "st", "/login?error=auth_failed", "OIDC upsert failed", false},
		{"account inactive", func(t *testing.T, _ *Handler, st *storefake.FakeStore) {
			p.respondWith(p.issue(t, good))
			addUser(st, 5, "olivia", "viewer", goodPassword).IsActive = false
		}, "st", "/login?error=disabled", "OIDC: account inactive", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, st := oidcHandler(t, p, nil)
			tc.prepare(t, h, st)
			rr := callback(t, h, tc.state)
			wantRedirect(t, rr, tc.loc)
			e := wantAudit(t, st, tc.audit)
			if e.Success {
				t.Fatal("refusal audited as success")
			}
			s := sessionFrom(t, h, rr, h.SessionCookieName())
			if s.Values["user_id"] != nil {
				t.Fatal("a refused login must not create a session")
			}
		})
	}
}

func TestOIDCCallback_SuccessCreatesSessionWithMappedRole(t *testing.T) {
	p := newIdP(t)
	cases := []struct {
		name   string
		claims map[string]interface{}
		mutate func(*config.Config)
		user   string
		role   string
	}{
		{"admin group wins", map[string]interface{}{"preferred_username": "olivia", "name": "Olivia O", "groups": []string{"viewers", "admins", "managers"}}, nil, "olivia", "admin"},
		{"manager group", map[string]interface{}{"preferred_username": "mo", "groups": []string{"managers"}}, nil, "mo", "manager"},
		{"viewer group", map[string]interface{}{"preferred_username": "vi", "groups": []string{"viewers"}}, nil, "vi", "viewer"},
		{"falls back to default role and email", map[string]interface{}{"email": "e@example.com", "groups": []string{"other"}}, func(c *config.Config) { c.OIDCDefaultRole = "viewer" }, "e@example.com", "viewer"},
		{"falls back to subject", map[string]interface{}{"groups": "not-a-list"}, func(c *config.Config) { c.OIDCDefaultRole = "viewer" }, "sub-9", "viewer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, st := oidcHandler(t, p, tc.mutate)
			claims := map[string]interface{}{"sub": "sub-9", "nonce": "nonce-1"}
			for k, v := range tc.claims {
				claims[k] = v
			}
			p.respondWith(p.issue(t, claims))
			rr := callback(t, h, "st")
			wantRedirect(t, rr, "/")
			s := sessionFrom(t, h, rr, h.SessionCookieName())
			if s.Values["username"] != tc.user || s.Values["role"] != tc.role || s.Values["csrf_token"] == "" {
				t.Fatalf("session = %v", s.Values)
			}
			wantAudit(t, st, "OIDC login")
			// The one-time round-trip cookie is expired by the callback.
			var cleared bool
			for _, c := range rr.Result().Cookies() {
				if c.Name == h.OIDCCookieName() && c.MaxAge < 0 {
					cleared = true
				}
			}
			if !cleared {
				t.Fatal("oidc round-trip cookie not expired")
			}
		})
	}
}

func TestMapGroupsToRole_UnconfiguredGroupsNeverMatch(t *testing.T) {
	h, _ := identityHandler(&config.Config{})
	if got := h.mapGroupsToRole([]string{"", "admins"}); got != "" {
		t.Fatalf("empty config matched %q", got)
	}
	if got := oidcRandomString(16); len(got) != 22 || got == oidcRandomString(16) {
		t.Fatalf("random string %q", got)
	}
}
