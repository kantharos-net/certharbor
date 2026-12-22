package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"certharbor/config"
)

// validConfig is a config that passes every startup check.
func validConfig() *config.Config {
	return &config.Config{
		SecretKey:             strings.Repeat("k", 40),
		SessionSecure:         true,
		WebTLSMode:            "provided",
		AllowedDomainSuffixes: []string{"example.com"},
		UICertDuration:        time.Hour,
		ACMEDirectoryURL:      config.ACMEProductionDirectoryURL,
	}
}

func TestValidateStartupConfig(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*config.Config)
		wantErr string
	}{
		{"valid", func(*config.Config) {}, ""},
		{"default secret key", func(c *config.Config) { c.SecretKey = weakSecretKey }, "SECRET_KEY is the default or shorter than 32 chars"},
		{"short secret key", func(c *config.Config) { c.SecretKey = "short" }, "SECRET_KEY is the default or shorter than 32 chars"},
		{"trust proxy with valid CIDRs", func(c *config.Config) { c.TrustProxy = true; c.TrustedProxyCIDRs = "10.0.0.0/8, 192.168.0.0/16" }, ""},
		{"trust proxy with bad CIDR", func(c *config.Config) { c.TrustProxy = true; c.TrustedProxyCIDRs = "not-a-cidr" }, "TRUST_PROXY=true requires a usable TRUSTED_PROXY_CIDRS: trusted proxy CIDR"},
		{"trust proxy with no CIDRs and no upstream", func(c *config.Config) { c.TrustProxy = true }, "or a WEB_UPSTREAM_HOST to resolve"},
		{"trust proxy with upstream host", func(c *config.Config) { c.TrustProxy = true; c.WebUpstreamHost = "web" }, ""},
		{"untrusted proxy ignores bad CIDRs", func(c *config.Config) { c.TrustedProxyCIDRs = "not-a-cidr" }, ""},
		{"stepca without hostname", func(c *config.Config) { c.WebTLSMode = "stepca" }, "WEB_HOSTNAME is required when WEB_TLS_MODE=stepca"},
		{"stepca with hostname", func(c *config.Config) { c.WebTLSMode = "stepca"; c.WebHostname = "web.example.com" }, ""},
		{"unknown tls mode", func(c *config.Config) { c.WebTLSMode = "bogus" }, `WEB_TLS_MODE="bogus" is not one of stepca, provided`},
		{"empty tls mode", func(c *config.Config) { c.WebTLSMode = "" }, `WEB_TLS_MODE="" is not one of stepca, provided`},
		{"oidc invalid default role", func(c *config.Config) { c.OIDCEnabled = true; c.OIDCDefaultRole = "root" }, `OIDC_DEFAULT_ROLE="root" is not one of viewer, manager, admin`},
		{"oidc valid default role", func(c *config.Config) { c.OIDCEnabled = true; c.OIDCDefaultRole = "viewer" }, ""},
		{"oidc empty default role denies access", func(c *config.Config) { c.OIDCEnabled = true }, ""},
		{"oidc disabled ignores bad role", func(c *config.Config) { c.OIDCDefaultRole = "root" }, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validConfig()
			tt.mutate(cfg)
			err := validateStartupConfig(cfg)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
			}
			if !strings.HasPrefix(err.Error(), "FATAL: ") {
				t.Errorf("error %q must keep the FATAL: prefix", err)
			}
		})
	}
}

// The first failing check wins, in the order the checks always ran.
func TestValidateStartupConfig_Order(t *testing.T) {
	cfg := validConfig()
	cfg.SecretKey = "short"
	cfg.TrustProxy = true
	cfg.WebTLSMode = "bogus"
	cfg.OIDCEnabled = true
	cfg.OIDCDefaultRole = "root"

	steps := []struct{ want string }{
		{"SECRET_KEY"},
		{"TRUST_PROXY"},
		{"WEB_TLS_MODE"},
		{"OIDC_DEFAULT_ROLE"},
	}
	fix := []func(){
		func() { cfg.SecretKey = strings.Repeat("k", 40) },
		func() { cfg.TrustedProxyCIDRs = "10.0.0.0/8" },
		func() { cfg.WebTLSMode = "provided" },
		func() {},
	}
	for i, s := range steps {
		err := validateStartupConfig(cfg)
		if err == nil || !strings.Contains(err.Error(), s.want) {
			t.Fatalf("step %d: error = %v, want containing %q", i, err, s.want)
		}
		fix[i]()
	}
	cfg.OIDCDefaultRole = "admin"
	if err := validateStartupConfig(cfg); err != nil {
		t.Fatalf("all fixed: %v", err)
	}
}

func TestStartupWarnings(t *testing.T) {
	if got := startupWarnings(validConfig()); len(got) != 0 {
		t.Fatalf("valid config produced warnings: %v", got)
	}

	cfg := validConfig()
	cfg.SessionSecure = false
	cfg.AllowedDomainSuffixes = nil
	cfg.UICertDuration = time.Minute
	cfg.ACMEDirectoryURL = "https://acme.test/dir"
	got := startupWarnings(cfg)
	wantPrefixes := []string{"SESSION_SECURE=false", "ALLOWED_DOMAIN_SUFFIXES is unset", "UI_CERT_DURATION is under 10 minutes", "LE_ACME_DIRECTORY_URL is not"}
	if len(got) != len(wantPrefixes) {
		t.Fatalf("got %d warnings, want %d: %v", len(got), len(wantPrefixes), got)
	}
	for i, p := range wantPrefixes {
		if !strings.HasPrefix(got[i].msg, p) {
			t.Errorf("warning %d = %q, want prefix %q", i, got[i].msg, p)
		}
	}
	logStartupWarnings(cfg)
}

func TestBuildTrustedProxies(t *testing.T) {
	t.Run("proxy trust off", func(t *testing.T) {
		set, err := buildTrustedProxies(validConfig(), nil)
		if err != nil || set != nil {
			t.Fatalf("got (%v, %v), want (nil, nil)", set, err)
		}
	})
	t.Run("explicit CIDRs are used verbatim", func(t *testing.T) {
		cfg := validConfig()
		cfg.TrustProxy = true
		cfg.TrustedProxyCIDRs = "10.0.0.0/8"
		set, err := buildTrustedProxies(cfg, nil)
		if err != nil {
			t.Fatalf("buildTrustedProxies: %v", err)
		}
		if !set.Contains(net.ParseIP("10.1.2.3")) || set.Contains(net.ParseIP("192.168.1.1")) {
			t.Error("set must trust exactly the listed CIDR")
		}
	})
	t.Run("bad CIDRs error", func(t *testing.T) {
		cfg := validConfig()
		cfg.TrustProxy = true
		cfg.TrustedProxyCIDRs = "nope"
		if _, err := buildTrustedProxies(cfg, nil); err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("upstream host resolved", func(t *testing.T) {
		cfg := validConfig()
		cfg.TrustProxy = true
		cfg.WebUpstreamHost = "web"
		lookup := func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("172.20.0.5")}}, nil
		}
		set, err := buildTrustedProxies(cfg, lookup)
		if err != nil {
			t.Fatalf("buildTrustedProxies: %v", err)
		}
		if !set.Contains(net.ParseIP("172.20.0.5")) || set.Contains(net.ParseIP("172.20.0.6")) {
			t.Error("set must trust exactly the resolved address")
		}
	})
	t.Run("unresolvable upstream is not fatal and trusts nothing", func(t *testing.T) {
		cfg := validConfig()
		cfg.TrustProxy = true
		cfg.WebUpstreamHost = "web"
		lookup := func(context.Context, string) ([]net.IPAddr, error) { return nil, errors.New("no such host") }
		set, err := buildTrustedProxies(cfg, lookup)
		if err != nil {
			t.Fatalf("buildTrustedProxies: %v", err)
		}
		if set.Contains(net.ParseIP("172.20.0.5")) {
			t.Error("unresolved set must trust nothing")
		}
	})
}
