package stepca

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"certharbor/config"
)

func TestNew_RejectsUnreadableRootCert(t *testing.T) {
	_, err := New(&config.Config{CAURL: "https://ca.invalid", RootCert: "/nonexistent/root.crt"})
	if err == nil || !strings.Contains(err.Error(), "building CA client") {
		t.Fatalf("New error = %v, want building CA client failure", err)
	}
}

func TestClient_Health(t *testing.T) {
	cfg := newTestCA(t)
	c, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := c.Health(t.Context()); err != nil {
		t.Fatalf("Health: %v", err)
	}
}

func TestClient_Health_ServerError(t *testing.T) {
	f := newCAFixture(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	c, err := New(f.start(t, mux))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	err = c.Health(t.Context())
	if err == nil {
		t.Fatal("Health: expected error for 500 response")
	}
	if strings.Contains(err.Error(), "timed out") {
		t.Errorf("non-deadline failure must not be reported as timeout: %v", err)
	}
}

func TestClient_Provisioners(t *testing.T) {
	f := newCAFixture(t)
	c, err := New(f.start(t, f.baseMux()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got, err := c.Provisioners(t.Context())
	if err != nil {
		t.Fatalf("Provisioners: %v", err)
	}
	if len(got) != 1 || got[0].Name != f.provisionerName || got[0].Type != "JWK" {
		t.Errorf("Provisioners = %+v, want one JWK provisioner named %q", got, f.provisionerName)
	}
}

func TestClient_Provisioners_ServerError(t *testing.T) {
	f := newCAFixture(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/provisioners", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	c, err := New(f.start(t, mux))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := c.Provisioners(t.Context()); err == nil {
		t.Fatal("Provisioners: expected error for 500 response")
	}
}

func TestTimeoutErr(t *testing.T) {
	base := errors.New("boom")

	if got := timeoutErr(t.Context(), base); !errors.Is(got, base) || strings.Contains(got.Error(), "timed out") {
		t.Errorf("live context: got %v, want the original error unchanged", got)
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	got := timeoutErr(ctx, base)
	if !errors.Is(got, base) || !strings.Contains(got.Error(), "timed out after") {
		t.Errorf("expired context: got %v, want wrapped timeout error", got)
	}
}

// The handler outlives the caller's short deadline, proving Health surfaces
// the deadline as the stepca timeout message rather than a bare transport error.
func TestClient_Health_DeadlineReportedAsTimeout(t *testing.T) {
	f := newCAFixture(t)
	mux := http.NewServeMux()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	mux.HandleFunc("/health", func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	c, err := New(f.start(t, mux))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// withTimeout derives from the caller's ctx, so a short parent deadline
	// expires first; cctx.Err() is then DeadlineExceeded.
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	err = c.Health(ctx)
	if err == nil || !strings.Contains(err.Error(), "timed out after") {
		t.Fatalf("Health error = %v, want timeout error", err)
	}
}
