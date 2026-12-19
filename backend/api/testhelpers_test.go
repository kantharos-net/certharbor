package api_test

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	humaapi "certharbor/api"
	"certharbor/config"
	"certharbor/handlers"
	"certharbor/internal/testutil"
	"certharbor/internal/testutil/storefake"
	"certharbor/models"
	"certharbor/security"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/sessions"
)

// storeServer is a Mount-ed API over a FakeStore with one seeded user per
// role. Sessions are minted by /test-login/{id}, so a test logs in once per
// role and reuses the cookie jar (the login rate limiter never runs).
type storeServer struct {
	*httptest.Server
	Store *storefake.FakeStore
	Users map[string]*models.User // keyed by role
	Dir   string
}

const roleUserBase = 100

// newStoreServer wires handlers.Handler to a FakeStore and a FakeCA, with
// every filesystem path inside t.TempDir so no test can touch real state.
func newStoreServer(t *testing.T) *storeServer {
	t.Helper()
	hashKey, blockKey, err := security.DeriveSessionKeys("api-store-server-test-key-not-for-prod!")
	if err != nil {
		t.Fatalf("DeriveSessionKeys: %v", err)
	}
	cookies := sessions.NewCookieStore(hashKey, blockKey)
	cookies.Options = &sessions.Options{Path: "/", MaxAge: 28800, HttpOnly: true, SameSite: http.SameSiteLaxMode}

	dir := t.TempDir()
	cfg := &config.Config{CertsDir: dir, UploadDir: dir, BackupDir: dir}
	h := handlers.NewWithFS(nil, cfg, cookies, nil)
	fake := &storefake.FakeStore{Users: map[int]*models.User{}}
	h.SetStore(fake)
	h.SetCAClient(&testutil.FakeCA{})

	users := map[string]*models.User{}
	for i, role := range []string{"viewer", "manager", "admin"} {
		u := &models.User{ID: roleUserBase + i, Username: "test-" + role, Role: role, IsActive: true, SessionEpoch: 1}
		fake.Users[u.ID] = u
		users[role] = u
	}

	r := chi.NewRouter()
	r.Post("/test-login/{id}", func(w http.ResponseWriter, req *http.Request) {
		id, err := strconv.Atoi(chi.URLParam(req, "id"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sess, _ := cookies.Get(req, h.SessionCookieName())
		now := time.Now().Unix()
		sess.Values["user_id"] = id
		sess.Values["session_epoch"] = 1
		sess.Values["session_created_at"] = now
		sess.Values["last_activity"] = now
		sess.Values["csrf_token"] = testCSRFToken
		if err := sess.Save(req, w); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	humaapi.Mount(r, h, func(id int) (*models.User, error) {
		u, err := fake.GetUserByID(id)
		if err != nil {
			return nil, nil //nolint:nilerr // the loader contract treats a missing row as no user
		}
		return u, nil
	})

	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return &storeServer{Server: srv, Store: fake, Users: users, Dir: dir}
}

// clientFor returns a cookie-jar client logged in as the seeded user of role.
func (s *storeServer) clientFor(t *testing.T, role string) *http.Client {
	t.Helper()
	u, ok := s.Users[role]
	if !ok {
		t.Fatalf("no seeded user for role %q", role)
	}
	client := newClient(t)
	resp := doRequest(t, client, http.MethodPost, s.URL+"/test-login/"+strconv.Itoa(u.ID), nil, nil) //nolint:bodyclose // closed via t.Cleanup inside doRequest
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("test-login as %s: status = %d", role, resp.StatusCode)
	}
	return client
}

// send issues method path with the CSRF header on unsafe methods and an
// optional JSON body, returning the response.
func (s *storeServer) send(t *testing.T, client *http.Client, method, path, jsonBody string) *http.Response {
	t.Helper()
	var body *strings.Reader
	if jsonBody != "" {
		body = strings.NewReader(jsonBody)
	} else {
		body = strings.NewReader("")
	}
	return doRequest(t, client, method, s.URL+path, body, func(r *http.Request) {
		if jsonBody != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if method != http.MethodGet {
			r.Header.Set("X-CSRF-Token", testCSRFToken)
		}
	})
}
