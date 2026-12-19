package handlers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"net/url"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	appdb "certharbor/db"
)

// oidcRandomString returns a URL-safe random string of n bytes (base64 encoded).
func oidcRandomString(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// oidcLoginError redirects to /login with a closed-enum error code the SPA
// (frontend/src/auth/oidcErrors.ts) maps to display text. Codes outside its
// three-item list ("denied", "expired", "disabled") fall through to its
// generic fallback message, which is why most failures below share
// "auth_failed" rather than inventing a bespoke code each.
func oidcLoginError(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/login?error="+url.QueryEscape(code), http.StatusFound)
}

// mapGroupsToRole returns the highest-privilege role that matches one of the
// given groups. Precedence: admin > manager > viewer. Returns "" when no group
// matches and the caller must apply OIDCDefaultRole.
func (h *Handler) mapGroupsToRole(groups []string) string {
	groupSet := make(map[string]struct{}, len(groups))
	for _, g := range groups {
		groupSet[g] = struct{}{}
	}
	if h.cfg.OIDCGroupAdmin != "" {
		if _, ok := groupSet[h.cfg.OIDCGroupAdmin]; ok {
			return "admin"
		}
	}
	if h.cfg.OIDCGroupManager != "" {
		if _, ok := groupSet[h.cfg.OIDCGroupManager]; ok {
			return "manager"
		}
	}
	if h.cfg.OIDCGroupViewer != "" {
		if _, ok := groupSet[h.cfg.OIDCGroupViewer]; ok {
			return "viewer"
		}
	}
	return ""
}

// OIDCLogin initiates the OIDC authorization code + PKCE flow.
// GET /auth/oidc/login
func (h *Handler) OIDCLogin(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.OIDCEnabled || h.oidcOAuth2Config == nil {
		http.Error(w, "OIDC not enabled", http.StatusNotFound)
		return
	}

	state := oidcRandomString(16)
	nonce := oidcRandomString(16)
	verifier := oidcRandomString(32)

	// The separate Lax cookie, not the Strict session cookie: the browser
	// will not send a Strict cookie on the navigation back from the provider.
	s := h.oidcSession(r)
	s.Values["oidc_state"] = state
	s.Values["oidc_nonce"] = nonce
	s.Values["oidc_verifier"] = verifier
	_ = s.Save(r, w)

	url := h.oidcOAuth2Config.AuthCodeURL(
		state,
		gooidc.Nonce(nonce),
		oauth2.S256ChallengeOption(verifier),
	)
	http.Redirect(w, r, url, http.StatusFound)
}

// OIDCCallback handles the provider redirect after user authentication.
// GET /auth/oidc/callback
func (h *Handler) OIDCCallback(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.OIDCEnabled || h.oidcOAuth2Config == nil || h.oidcVerifier == nil {
		http.Error(w, "OIDC not enabled", http.StatusNotFound)
		return
	}

	s := h.oidcSession(r)
	ip := clientIP(r)

	// --- state check ---
	savedState, _ := s.Values["oidc_state"].(string)
	if savedState == "" || r.URL.Query().Get("state") != savedState {
		_ = h.dataStore().LogAuth("", ip, false, "OIDC callback: state mismatch")
		oidcLoginError(w, r, "auth_failed")
		return
	}

	savedNonce, _ := s.Values["oidc_nonce"].(string)
	savedVerifier, _ := s.Values["oidc_verifier"].(string)

	// The whole cookie is one-time, so it is expired rather than emptied.
	h.clearOIDCSession(w, r, s)

	// --- exchange code ---
	ctx := context.Background()
	token, err := h.oidcOAuth2Config.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(savedVerifier))
	if err != nil {
		// Log the detail server-side only; the audit record gets a fixed string
		// so that raw tokens or error payloads from the IdP are never persisted.
		log.Printf("[oidc] token exchange failed ip=%q: %v", ip, err) //nolint:gosec // G706: ip already stored in auth_log; error value is from the IdP library
		_ = h.dataStore().LogAuth("", ip, false, "OIDC token exchange failed")
		oidcLoginError(w, r, "auth_failed")
		return
	}

	// --- verify ID token ---
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		_ = h.dataStore().LogAuth("", ip, false, "OIDC: no id_token in response")
		oidcLoginError(w, r, "auth_failed")
		return
	}
	idToken, err := h.oidcVerifier.Verify(ctx, rawIDToken)
	if err != nil {
		// Raw JWT content may appear in verification errors, keep it server-side.
		log.Printf("[oidc] id_token verification failed ip=%q: %v", ip, err) //nolint:gosec // G706: ip already stored in auth_log
		_ = h.dataStore().LogAuth("", ip, false, "OIDC id_token verification failed")
		oidcLoginError(w, r, "auth_failed")
		return
	}

	// --- check nonce ---
	if idToken.Nonce != savedNonce {
		_ = h.dataStore().LogAuth("", ip, false, "OIDC nonce mismatch")
		oidcLoginError(w, r, "auth_failed")
		return
	}

	// --- extract claims ---
	var claims map[string]interface{}
	if err := idToken.Claims(&claims); err != nil {
		// Claim values from the IdP may contain PII, log server-side only.
		log.Printf("[oidc] claims parse failed ip=%q: %v", ip, err) //nolint:gosec // G706: ip already stored in auth_log
		_ = h.dataStore().LogAuth("", ip, false, "OIDC claims parse failed")
		oidcLoginError(w, r, "auth_failed")
		return
	}

	// preferred_username, fall back to email, then sub
	username := ""
	if v, ok := claims["preferred_username"].(string); ok && v != "" {
		username = v
	} else if v, ok := claims["email"].(string); ok && v != "" {
		username = v
	} else {
		username = idToken.Subject
	}

	displayName, _ := claims["name"].(string)
	if displayName == "" {
		displayName = username
	}

	// --- map groups to role ---
	var groups []string
	if raw, ok := claims[h.cfg.OIDCGroupClaim]; ok {
		switch v := raw.(type) {
		case []interface{}:
			for _, item := range v {
				if s, ok := item.(string); ok {
					groups = append(groups, s)
				}
			}
		case []string:
			groups = v
		}
	}

	role := h.mapGroupsToRole(groups)
	if role == "" {
		role = h.cfg.OIDCDefaultRole
	}
	if role == "" {
		_ = h.dataStore().LogAuth(username, ip, false, "OIDC: no matching group, access denied")
		oidcLoginError(w, r, "denied")
		return
	}

	// --- upsert user ---
	user, err := h.dataStore().UpsertOIDCUser(username, displayName, role, h.cfg.OIDCSyncRole)
	if errors.Is(err, appdb.ErrOIDCLocalUser) {
		_ = h.dataStore().LogAuth(username, ip, false, "OIDC: username collides with a local account")
		oidcLoginError(w, r, "denied")
		return
	}
	if err != nil || user == nil {
		// DB errors may surface internal details; log server-side, store a fixed reason.
		if err != nil {
			log.Printf("[oidc] upsert failed username=%q: %v", username, err) //nolint:gosec // G706: username from IdP token already written to DB on this path
		}
		_ = h.dataStore().LogAuth(username, ip, false, "OIDC upsert failed")
		oidcLoginError(w, r, "auth_failed")
		return
	}

	if !user.IsActive {
		_ = h.dataStore().LogAuth(username, ip, false, "OIDC: account inactive")
		oidcLoginError(w, r, "disabled")
		return
	}

	// --- complete login (reuses auth.go:154, sets session, clears rate limit, logs) ---
	h.completeLogin(w, r, user, "OIDC login")
	http.Redirect(w, r, "/", http.StatusFound)
}
