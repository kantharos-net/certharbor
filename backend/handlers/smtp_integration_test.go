//go:build integration

package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"certharbor/internal/testutil/pgtest"
)

const (
	mailpitSMTPEnv = "MAILPIT_SMTP_ADDR" // host:port, default localhost:1025
	mailpitAPIEnv  = "MAILPIT_API_URL"   // default http://localhost:8025
)

// mailpitTarget returns the SMTP host, port and API base of the mailpit
// service, or skips (fails under CERTHARBOR_INTEGRATION_REQUIRED=1) when it is
// not listening.
func mailpitTarget(t *testing.T) (host string, port int, api string) {
	t.Helper()
	addr := os.Getenv(mailpitSMTPEnv)
	if addr == "" {
		addr = "localhost:1025"
	}
	api = os.Getenv(mailpitAPIEnv)
	if api == "" {
		api = "http://localhost:8025"
	}
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		if pgtest.Required() {
			t.Fatalf("mailpit not reachable at %s and CERTHARBOR_INTEGRATION_REQUIRED=1: %v", addr, err)
		}
		t.Skipf("mailpit not reachable at %s (%v), skipping", addr, err)
	}
	_ = conn.Close()
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("%s=%q: %v", mailpitSMTPEnv, addr, err)
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		t.Fatalf("%s port %q: %v", mailpitSMTPEnv, p, err)
	}
	return h, n, api
}

type mailpitMessage struct {
	Subject string `json:"Subject"`
	From    struct{ Address string }
	To      []struct{ Address string }
	Snippet string
}

// mailpitFind polls the mailpit search API until a message with the given
// subject shows up.
func mailpitFind(t *testing.T, api, subject string) mailpitMessage {
	t.Helper()
	q := url.QueryEscape(fmt.Sprintf("subject:%q", subject))
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := http.Get(api + "/api/v1/search?query=" + q) //nolint:gosec,noctx // G107: test-only URL from env
		if err != nil {
			t.Fatalf("mailpit search: %v", err)
		}
		var out struct {
			Messages []mailpitMessage `json:"messages"`
		}
		err = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("decode mailpit search: %v", err)
		}
		if len(out.Messages) > 0 {
			return out.Messages[0]
		}
		if time.Now().After(deadline) {
			t.Fatalf("no message with subject %q reached mailpit", subject)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func TestSMTPMailer_DeliversMessageToMailpit(t *testing.T) {
	host, port, api := mailpitTarget(t)
	subject := fmt.Sprintf("certharbor integration %d", time.Now().UnixNano())
	body := "reset link: https://ca.example.test/reset-password?token=abc"

	m := &smtpMailer{host: host, port: port, security: "none", from: "certharbor@example.test"}
	if err := m.Send(context.Background(), []string{"user@example.test"}, subject, body); err != nil {
		t.Fatalf("Send: %v", err)
	}

	got := mailpitFind(t, api, subject)
	if got.From.Address != "certharbor@example.test" {
		t.Errorf("from = %q, want certharbor@example.test", got.From.Address)
	}
	if len(got.To) != 1 || got.To[0].Address != "user@example.test" {
		t.Errorf("to = %+v, want exactly user@example.test", got.To)
	}
	if !strings.Contains(got.Snippet, "reset link:") {
		t.Errorf("body snippet %q does not carry the sent text", got.Snippet)
	}
}

func TestSMTPMailer_StartTLSRefusedWhenServerDoesNotAdvertiseIt(t *testing.T) {
	host, port, _ := mailpitTarget(t)
	m := &smtpMailer{host: host, port: port, security: "starttls", from: "certharbor@example.test"}
	err := m.Send(context.Background(), []string{"user@example.test"}, "never delivered", "body")
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("Send error = %v, want a STARTTLS refusal (no silent downgrade to plaintext)", err)
	}
}

func TestSMTPMailer_RejectsHeaderInjectionBeforeDialing(t *testing.T) {
	host, port, _ := mailpitTarget(t)
	m := &smtpMailer{host: host, port: port, security: "none", from: "certharbor@example.test"}
	err := m.Send(context.Background(), []string{"a@example.test\r\nBcc: evil@example.test"}, "subject", "body")
	if err == nil {
		t.Fatal("Send accepted a recipient containing CRLF")
	}
}
