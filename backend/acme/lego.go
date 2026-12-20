package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/http01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/registration"
)

// issueMu serializes all IssueCert calls.  Concurrent issuance races on:
//   - loadOrCreateKey / saveRegistration (shared account key file);
//   - os.Setenv (process-global environment, fixed below by using Config.AuthToken);
//   - the ACME client state machine itself.
//
// A single-writer mutex is the simplest correct fix; ACME issuance is slow
// (~seconds) so queueing is acceptable.
var issueMu sync.Mutex

// ACME path and URL constants.
const (
	// ACMEDirectory is the root directory for ACME certificate storage.
	ACMEDirectory    = "/opt/certharbor/le-certs"
	ACMEAccountFile  = "/opt/certharbor/le-certs/account.json"
	ACMEKeyFile      = "/opt/certharbor/le-certs/account.key"
	ACMEProductionCA = "https://acme-v02.api.letsencrypt.org/directory"
	ACMEStagingCA    = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// storageDir is where IssueCert keeps the account key, registration and issued
// certificates. It is a variable only so tests can redirect it to a temp dir.
var storageDir = ACMEDirectory

func accountKeyPath() string  { return filepath.Join(storageDir, filepath.Base(ACMEKeyFile)) }
func accountFilePath() string { return filepath.Join(storageDir, filepath.Base(ACMEAccountFile)) }

// validDomain accepts hostnames, FQDNs, and wildcards (*.example.com); mirrors
// validIdentifier in package handlers (handlers/identifiers.go). Every label
// must begin and end with an alphanumeric, so no separator or dot-segment can
// match: a value passing this check is safe to join into a filesystem path.
var validDomain = regexp.MustCompile(`^(\*\.)?[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?)*$`)

// certDirFor validates domain and returns its storage directory under
// ACMEDirectory.  Single entry point so no caller can join an unchecked value.
func certDirFor(domain string) (string, error) {
	if domain == "" {
		return "", fmt.Errorf("domain must not be empty")
	}
	if len(domain) > 253 {
		return "", fmt.Errorf("domain %q exceeds 253 characters", domain)
	}
	if !validDomain.MatchString(domain) {
		return "", fmt.Errorf("domain %q contains disallowed characters", domain)
	}
	return filepath.Join(storageDir, domain), nil
}

// ACMEUser implements the registration.User interface for the ACME account.
//
//nolint:revive // ACME prefix is intentional: these names were stable before the package prefix convention was adopted
type ACMEUser struct {
	Email        string
	Registration *registration.Resource
	key          crypto.PrivateKey
}

// GetEmail returns the ACME account email address.
func (u *ACMEUser) GetEmail() string { return u.Email }

// GetRegistration returns the ACME registration resource.
func (u *ACMEUser) GetRegistration() *registration.Resource { return u.Registration }

// GetPrivateKey returns the ACME account private key.
func (u *ACMEUser) GetPrivateKey() crypto.PrivateKey { return u.key }

// ACMEConfig holds the configuration for a single ACME certificate issuance.
//
//nolint:revive // ACME prefix is intentional: these names were stable before the package prefix convention was adopted
type ACMEConfig struct {
	Email     string
	Domain    string
	Provider  string // http01, cloudflare, route53, manual
	CFToken   string
	CFZoneID  string
	R53KeyID  string
	R53Secret string
	R53Region string
	Staging   bool

	// Empty falls back to the ACMEProductionCA/ACMEStagingCA selection below.
	DirectoryURL string
}

// ACMEResult holds the file paths and timestamps of an issued ACME certificate.
//
//nolint:revive // ACME prefix is intentional: these names were stable before the package prefix convention was adopted
type ACMEResult struct {
	CertPath  string
	KeyPath   string
	IssuedAt  *time.Time
	ExpiresAt *time.Time
}

// IssueCert issues a Let's Encrypt certificate.
// It is safe to call concurrently; a package-level mutex serializes access to
// shared state (account key file, registration file, and the ACME client).
// IssueCert issues or renews a Let's Encrypt certificate for the domain in cfg.
// It is safe to call concurrently; a package-level mutex serializes access to
// shared state (account key file, registration file, and the ACME client).
func IssueCert(cfg *ACMEConfig) (*ACMEResult, error) {
	issueMu.Lock()
	defer issueMu.Unlock()

	certDir, err := certDirFor(cfg.Domain)
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(certDir, 0o700); err != nil {
		return nil, fmt.Errorf("creating cert directory: %w", err)
	}

	// Load or create the account key (protected by issueMu)
	privateKey, err := loadOrCreateKey(accountKeyPath())
	if err != nil {
		return nil, fmt.Errorf("account key: %w", err)
	}

	user := &ACMEUser{Email: cfg.Email, key: privateKey}

	// Load existing registration if present (protected by issueMu)
	if reg, err := loadRegistration(accountFilePath()); err == nil {
		user.Registration = reg
	}

	// Select CA
	caURL := ACMEProductionCA
	if cfg.Staging {
		caURL = ACMEStagingCA
	}
	if cfg.DirectoryURL != "" {
		caURL = cfg.DirectoryURL
	}

	// Create the LEGO client
	legoConfig := lego.NewConfig(user)
	legoConfig.CADirURL = caURL
	legoConfig.Certificate.KeyType = certcrypto.EC256

	client, err := lego.NewClient(legoConfig)
	if err != nil {
		return nil, fmt.Errorf("lego client: %w", err)
	}

	// Configure the challenge provider
	switch cfg.Provider {
	case "http01":
		if err := client.Challenge.SetHTTP01Provider(http01.NewProviderServer("", "80")); err != nil {
			return nil, fmt.Errorf("setting http01 provider: %w", err)
		}
	case "cloudflare":
		if cfg.CFToken == "" {
			return nil, fmt.Errorf("Cloudflare API token is not set")
		}
		// Pass the token via Config.AuthToken instead of os.Setenv to avoid
		// the process-global environment mutation that races under concurrent
		// issuance (H-lego-race).
		cfCfg := cloudflare.NewDefaultConfig()
		cfCfg.AuthToken = cfg.CFToken
		cp, err := cloudflare.NewDNSProviderConfig(cfCfg)
		if err != nil {
			return nil, fmt.Errorf("cloudflare provider: %w", err)
		}
		if err := client.Challenge.SetDNS01Provider(cp); err != nil {
			return nil, fmt.Errorf("setting dns01 provider: %w", err)
		}
	default:
		return nil, fmt.Errorf("unknown provider: %s", cfg.Provider)
	}

	// Register if not already registered
	if user.Registration == nil {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("registration: %w", err)
		}
		user.Registration = reg
		saveRegistration(accountFilePath(), reg)
	}

	// Request the certificate
	request := certificate.ObtainRequest{
		Domains: []string{cfg.Domain},
		Bundle:  true,
	}
	certs, err := client.Certificate.Obtain(request)
	if err != nil {
		return nil, fmt.Errorf("certificate issuance: %w", err)
	}

	// Save files
	certPath := filepath.Join(certDir, "certificate.crt")
	keyPath := filepath.Join(certDir, "private.key")

	if err := os.WriteFile(certPath, certs.Certificate, 0o644); err != nil { //nolint:gosec // G306: certificates are world-readable by design
		return nil, err
	}
	if err := os.WriteFile(keyPath, certs.PrivateKey, 0o600); err != nil {
		return nil, err
	}

	// Parse certificate dates
	issued, expires := parseCertDates(certs.Certificate)

	return &ACMEResult{
		CertPath:  certPath,
		KeyPath:   keyPath,
		IssuedAt:  issued,
		ExpiresAt: expires,
	}, nil
}

func parseCertDates(certPEM []byte) (issued, expires *time.Time) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return issued, expires
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return issued, expires
	}
	i := cert.NotBefore
	e := cert.NotAfter
	return &i, &e
}

func loadOrCreateKey(path string) (crypto.PrivateKey, error) {
	//nolint:gosec // G304: path is ACMEKeyFile constant or derived from the ACME data directory
	if data, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(data)
		if block != nil {
			return x509.ParseECPrivateKey(block.Bytes)
		}
	}
	// Generate a new key
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	data, _ := x509.MarshalECPrivateKey(key)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("creating key directory: %w", err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: data}), 0o600); err != nil {
		return nil, fmt.Errorf("saving account key: %w", err)
	}
	return key, nil
}

type savedRegistration struct {
	Body *registration.Resource
}

func saveRegistration(path string, reg *registration.Resource) {
	data, _ := json.Marshal(&savedRegistration{Body: reg})
	// best-effort: failure to save registration does not abort the certificate issuance
	_ = os.WriteFile(path, data, 0o600)
}

func loadRegistration(path string) (*registration.Resource, error) {
	//nolint:gosec // G304: path is ACMEAccountFile constant or derived from the ACME data directory
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s savedRegistration
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return s.Body, nil
}

// Issuer issues a certificate for an ACMEConfig. It is the seam handlers use
// so the lego flow (network, DNS, account files) can be replaced in tests.
type Issuer interface {
	Issue(ctx context.Context, cfg *ACMEConfig) (*ACMEResult, error)
}

// DefaultIssuer is the production Issuer: it runs IssueCert unchanged. IssueCert
// takes no context today, so ctx is accepted for the interface and not consulted.
type DefaultIssuer struct{}

// Issue calls IssueCert.
func (DefaultIssuer) Issue(_ context.Context, cfg *ACMEConfig) (*ACMEResult, error) {
	return IssueCert(cfg)
}
