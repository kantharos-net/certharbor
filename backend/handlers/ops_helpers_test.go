package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// sessionRequest returns a request carrying a real encrypted session cookie
// for the given user, built with the handler's own cookie store.
func sessionRequest(t *testing.T, h *Handler, id int, username, role string) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	for _, c := range injectSession(t, h.store, map[interface{}]interface{}{"user_id": id, "username": username, "role": role}) {
		r.AddCookie(c)
	}
	return r
}
