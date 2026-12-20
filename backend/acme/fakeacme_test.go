package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeACME is a minimal RFC 8555 server over loopback TLS. It does not verify
// JWS signatures and always answers authorizations as already valid, so lego
// never tries to solve a challenge. Tests assert behavior of IssueCert, not
// the wire format.
type fakeACME struct {
	srv *httptest.Server

	// intercept runs first for every request. n is the 1-based count of
	// requests seen for that route. Returning true means it wrote the response.
	intercept func(route string, n int, w http.ResponseWriter, r *http.Request) bool

	mu     sync.Mutex
	hits   map[string]int
	nonce  int
	caKey  *ecdsa.PrivateKey
	caCert *x509.Certificate
	issued []byte
}

func (f *fakeACME) count(route string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[route]
}

func writeProblem(w http.ResponseWriter, status int, typ, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": typ, "detail": detail, "status": status})
}

// newFakeACME starts the server, points lego at its certificate through
// LEGO_CA_CERTIFICATES and redirects storageDir to a temp dir. It returns the
// fake and the directory URL.
func newFakeACME(t *testing.T) (*fakeACME, string) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fake acme test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	f := &fakeACME{hits: map[string]int{}, caKey: caKey, caCert: caCert}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)

	caFile := filepath.Join(t.TempDir(), "server.pem")
	serverPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.srv.Certificate().Raw})
	if err := os.WriteFile(caFile, serverPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEGO_CA_CERTIFICATES", caFile)

	useStorageDir(t, t.TempDir())
	return f, f.srv.URL + "/dir"
}

// useStorageDir redirects IssueCert storage for one test. Tests using it must
// not call t.Parallel because storageDir is a package variable.
func useStorageDir(t *testing.T, dir string) {
	t.Helper()
	orig := storageDir
	storageDir = dir
	t.Cleanup(func() { storageDir = orig })
}

func (f *fakeACME) serve(w http.ResponseWriter, r *http.Request) {
	route := r.URL.Path
	switch {
	case strings.HasPrefix(route, "/authz/"):
		route = "/authz"
	case strings.HasPrefix(route, "/order/"):
		route = "/order"
	case strings.HasPrefix(route, "/cert/"):
		route = "/cert"
	case strings.HasPrefix(route, "/finalize/"):
		route = "/finalize"
	}

	f.mu.Lock()
	f.hits[route]++
	n := f.hits[route]
	f.nonce++
	w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", f.nonce))
	f.mu.Unlock()

	if f.intercept != nil && f.intercept(route, n, w, r) {
		return
	}

	base := "https://" + r.Host
	switch route {
	case "/dir":
		writeJSON(w, http.StatusOK, map[string]string{
			"newNonce":   base + "/nonce",
			"newAccount": base + "/acct",
			"newOrder":   base + "/neworder",
			"revokeCert": base + "/revoke",
			"keyChange":  base + "/keychange",
		})
	case "/nonce":
		w.WriteHeader(http.StatusNoContent)
	case "/acct":
		w.Header().Set("Location", base+"/acct/1")
		writeJSON(w, http.StatusCreated, map[string]string{"status": "valid"})
	case "/neworder":
		var payload struct {
			Identifiers []map[string]string `json:"identifiers"`
		}
		decodePayload(r, &payload)
		w.Header().Set("Location", base+"/order/1")
		writeJSON(w, http.StatusCreated, map[string]any{
			"status":         "pending",
			"identifiers":    payload.Identifiers,
			"authorizations": []string{base + "/authz/1"},
			"finalize":       base + "/finalize/1",
		})
	case "/authz":
		writeJSON(w, http.StatusOK, map[string]any{
			"status":     "valid",
			"identifier": map[string]string{"type": "dns", "value": "fake"},
			"challenges": []any{},
		})
	case "/finalize":
		f.finalize(w, r, base)
	case "/order":
		writeJSON(w, http.StatusOK, map[string]any{"status": "valid", "certificate": base + "/cert/1"})
	case "/cert":
		f.mu.Lock()
		chain := f.issued
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(chain)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeACME) finalize(w http.ResponseWriter, r *http.Request, base string) {
	var payload struct {
		CSR string `json:"csr"`
	}
	decodePayload(r, &payload)
	der, err := base64.RawURLEncoding.DecodeString(payload.CSR)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", "csr not base64url")
		return
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", err.Error())
		return
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      csr.Subject,
		DNSNames:     csr.DNSNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	leaf, err := x509.CreateCertificate(rand.Reader, tmpl, f.caCert, csr.PublicKey, f.caKey)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "urn:ietf:params:acme:error:serverInternal", err.Error())
		return
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.caCert.Raw})...)
	f.mu.Lock()
	f.issued = chain
	f.mu.Unlock()

	w.Header().Set("Location", base+"/order/1")
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "valid",
		"certificate": base + "/cert/1",
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// decodePayload reads the unverified JWS payload of a POST body into v.
func decodePayload(r *http.Request, v any) {
	var jws struct {
		Payload string `json:"payload"`
	}
	if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil || len(raw) == 0 {
		return
	}
	_ = json.Unmarshal(raw, v)
}
