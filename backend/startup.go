package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"certharbor/config"
	appdb "certharbor/db"
	mw "certharbor/middleware"
)

// weakSecretKey is the documented placeholder SECRET_KEY, refused at startup.
const weakSecretKey = "change-me-in-production-32chars!"

// validateStartupConfig runs the security-relevant startup checks in the
// order main() always has, returning the first failure. main() passes the
// error to log.Fatal, so the messages are the operator-facing fatal lines.
func validateStartupConfig(cfg *config.Config) error {
	if cfg.SecretKey == weakSecretKey || len(cfg.SecretKey) < 32 {
		return errors.New("FATAL: SECRET_KEY is the default or shorter than 32 chars, set a strong SECRET_KEY before starting")
	}
	if cfg.TrustProxy {
		switch {
		case strings.TrimSpace(cfg.TrustedProxyCIDRs) != "":
			if _, err := mw.ParseTrustedProxies(cfg.TrustedProxyCIDRs); err != nil {
				return fmt.Errorf("FATAL: TRUST_PROXY=true requires a usable TRUSTED_PROXY_CIDRS: %w", err)
			}
		case cfg.WebUpstreamHost == "":
			return errors.New("FATAL: TRUST_PROXY=true requires a usable TRUSTED_PROXY_CIDRS or a WEB_UPSTREAM_HOST to resolve")
		}
	}
	switch cfg.WebTLSMode {
	case "stepca":
		if cfg.WebHostname == "" {
			return errors.New("FATAL: WEB_HOSTNAME is required when WEB_TLS_MODE=stepca: it is the only name on nginx's certificate and there is no fallback")
		}
	case "provided":
	default:
		return fmt.Errorf("FATAL: WEB_TLS_MODE=%q is not one of stepca, provided", cfg.WebTLSMode)
	}
	// mapGroupsToRole only ever returns a known role, but it falls through to
	// this operator-supplied value, which would otherwise reach users.role
	// unchecked (V9).
	if cfg.OIDCEnabled && cfg.OIDCDefaultRole != "" && !appdb.ValidRole(cfg.OIDCDefaultRole) {
		return fmt.Errorf("FATAL: OIDC_DEFAULT_ROLE=%q is not one of viewer, manager, admin, leave it empty to deny access instead", cfg.OIDCDefaultRole)
	}
	return nil
}

// startupWarning is one non-fatal misconfiguration notice.
type startupWarning struct {
	msg   string
	attrs []any
}

// startupWarnings lists the non-fatal notices for cfg, in log order.
func startupWarnings(cfg *config.Config) []startupWarning {
	var w []startupWarning
	if !cfg.SessionSecure {
		w = append(w, startupWarning{msg: "SESSION_SECURE=false: session cookies will not carry the Secure flag; do not use this in production"})
	}
	if len(cfg.AllowedDomainSuffixes) == 0 {
		w = append(w, startupWarning{msg: "ALLOWED_DOMAIN_SUFFIXES is unset: certificate issuance is unrestricted and any manager can have the CA sign any name"})
	}
	if cfg.UICertDuration < 10*time.Minute {
		w = append(w, startupWarning{
			msg:   "UI_CERT_DURATION is under 10 minutes: this is a testing cadence, not an operational one",
			attrs: []any{"duration", cfg.UICertDuration},
		})
	}
	if cfg.ACMEDirectoryURL != config.ACMEProductionDirectoryURL {
		w = append(w, startupWarning{
			msg:   "LE_ACME_DIRECTORY_URL is not the Let's Encrypt production directory: ACME issuance will dial this instead",
			attrs: []any{"url", cfg.ACMEDirectoryURL},
		})
	}
	return w
}

func logStartupWarnings(cfg *config.Config) {
	for _, w := range startupWarnings(cfg) {
		slog.Warn(w.msg, w.attrs...)
	}
}

// buildTrustedProxies returns the peer set whose forwarding headers are
// believed (V4). An explicit list is used verbatim; otherwise the proxy's own
// name is resolved, and re-resolved, rather than pinned (D5 rule 3).
// Resolution cannot be a startup fatal: nginx is only started once this
// process is healthy, so its name never resolves this early. Call after
// validateStartupConfig.
func buildTrustedProxies(cfg *config.Config, lookup func(context.Context, string) ([]net.IPAddr, error)) (mw.ProxySet, error) {
	if !cfg.TrustProxy {
		return nil, nil
	}
	if strings.TrimSpace(cfg.TrustedProxyCIDRs) != "" {
		return mw.ParseTrustedProxies(cfg.TrustedProxyCIDRs)
	}
	resolved := mw.NewResolvedProxies(cfg.WebUpstreamHost, lookup)
	if err := resolved.Refresh(context.Background()); err != nil {
		slog.Warn("trusted proxy name does not resolve yet: forwarding headers are ignored until it does",
			"host", cfg.WebUpstreamHost, "err", err)
	}
	go resolved.Run(context.Background(), trustedProxyRefresh)
	return resolved, nil
}
