package certificate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/brooqs/quietgateway/internal/proxyhost"
)

const (
	// ProviderCloudflare is the ACME DNS-01 provider.
	ProviderCloudflare = "cloudflare"
	// ProviderCustom identifies a custom certificate uploaded by the operator.
	ProviderCustom = "custom"
	// ProviderImported identifies a custom certificate imported from an existing installation.
	ProviderImported = "imported"
	// ProviderLetsEncrypt identifies a Let's Encrypt certificate imported from Nginx Proxy Manager.
	ProviderLetsEncrypt = "letsencrypt"
	// StatusPending means issuance is in progress.
	StatusPending = "pending"
	// StatusIssued means a valid certificate bundle is available.
	StatusIssued = "issued"
	// StatusError means the last issuance attempt failed.
	StatusError = "error"
)

// ErrProviderNotConfigured is returned when no Cloudflare API token is configured.
var ErrProviderNotConfigured = errors.New("Cloudflare DNS API token is not configured")

// Bundle contains a PEM-encoded certificate chain and matching private key.
type Bundle struct {
	CertificatePEM []byte
	PrivateKeyPEM  []byte
	NotBefore      time.Time
	NotAfter       time.Time
}

// Issuer obtains a certificate for the requested domains.
type Issuer interface {
	Obtain(ctx context.Context, domains []string, email string) (Bundle, error)
}

// ConfigurableIssuer is an issuer whose provider settings can be updated at runtime.
type ConfigurableIssuer interface {
	Issuer
	Configure(token string, staging bool, dnsResolvers []string)
	Configured() bool
}

// ValidateDomains normalizes and validates a certificate domain list.
func ValidateDomains(input []string) ([]string, error) {
	domains := proxyhost.NormalizeDomains(strings.Join(input, "\n"))
	if len(domains) == 0 {
		return nil, errors.New("at least one domain name is required")
	}
	if len(domains) > 100 {
		return nil, errors.New("at most 100 domain names are allowed")
	}
	for _, domain := range domains {
		if err := proxyhost.ValidateDomain(domain); err != nil {
			return nil, err
		}
	}
	return domains, nil
}

// ValidateEmail validates the ACME account contact email address.
func ValidateEmail(value string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(value))
	if email == "" {
		return "", errors.New("ACME email is required")
	}
	parts := strings.SplitN(email, "@", 2)
	if len(email) > 254 || strings.Count(email, "@") != 1 || len(parts) != 2 ||
		parts[0] == "" || parts[1] == "" || strings.ContainsAny(email, " \t\r\n\x00") {
		return "", errors.New("ACME email must be a valid email address")
	}
	return email, nil
}

// Covers reports whether a certificate domain pattern covers the host domain.
// Wildcards cover exactly one leftmost DNS label, matching TLS semantics.
func Covers(patterns []string, domain string) bool {
	domain = strings.ToLower(strings.TrimSpace(domain))
	for _, pattern := range patterns {
		pattern = strings.ToLower(strings.TrimSpace(pattern))
		if pattern == "" {
			continue
		}
		if pattern == domain {
			return true
		}
		if !strings.HasPrefix(pattern, "*.") || strings.HasPrefix(domain, "*.") {
			continue
		}
		suffix := pattern[1:] // ".example.com"
		if !strings.HasSuffix(domain, suffix) {
			continue
		}
		label := strings.TrimSuffix(domain, suffix)
		if label != "" && !strings.Contains(label, ".") {
			return true
		}
	}
	return false
}

// CoversAll reports whether all host domains are covered by the certificate.
func CoversAll(patterns, domains []string) bool {
	for _, domain := range domains {
		if !Covers(patterns, domain) {
			return false
		}
	}
	return true
}

// ParseCustomBundle validates an operator-supplied certificate chain and
// private key, extracting validity dates and covered DNS names. The key must
// match the leaf certificate.
func ParseCustomBundle(certificatePEM, privateKeyPEM []byte) (Bundle, []string, error) {
	if len(certificatePEM) == 0 || len(privateKeyPEM) == 0 {
		return Bundle{}, nil, errors.New("certificate PEM and private key PEM are required")
	}
	if len(certificatePEM) > 512<<10 || len(privateKeyPEM) > 256<<10 {
		return Bundle{}, nil, errors.New("certificate or private key is too large")
	}
	pair, err := tls.X509KeyPair(certificatePEM, privateKeyPEM)
	if err != nil {
		return Bundle{}, nil, fmt.Errorf("certificate and private key do not form a valid pair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return Bundle{}, nil, errors.New("certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return Bundle{}, nil, fmt.Errorf("parse leaf certificate: %w", err)
	}
	if !leaf.NotAfter.After(time.Now()) {
		return Bundle{}, nil, errors.New("certificate is expired")
	}
	domains := make([]string, 0, len(leaf.DNSNames))
	seen := map[string]bool{}
	for _, value := range leaf.DNSNames {
		domain := strings.ToLower(strings.TrimSpace(value))
		if domain == "" || seen[domain] {
			continue
		}
		seen[domain] = true
		domains = append(domains, domain)
	}
	if len(domains) == 0 {
		commonName := strings.ToLower(strings.TrimSpace(leaf.Subject.CommonName))
		if commonName != "" && strings.Contains(commonName, ".") {
			domains = append(domains, commonName)
		}
	}
	if len(domains) == 0 {
		return Bundle{}, nil, errors.New("certificate does not contain any DNS names")
	}
	validated, err := ValidateDomains(domains)
	if err != nil {
		return Bundle{}, nil, fmt.Errorf("certificate DNS names are invalid: %w", err)
	}
	return Bundle{
		CertificatePEM: certificatePEM,
		PrivateKeyPEM:  privateKeyPEM,
		NotBefore:      leaf.NotBefore.UTC(),
		NotAfter:       leaf.NotAfter.UTC(),
	}, validated, nil
}

// WriteBundle atomically stores a certificate bundle in the data directory.
func WriteBundle(dataDir string, id int64, bundle Bundle) (string, string, error) {
	if len(bundle.CertificatePEM) == 0 || len(bundle.PrivateKeyPEM) == 0 {
		return "", "", errors.New("certificate bundle is incomplete")
	}
	base, err := filepath.Abs(filepath.Join(dataDir, "certificates", strconv.FormatInt(id, 10)))
	if err != nil {
		return "", "", fmt.Errorf("resolve certificate directory: %w", err)
	}
	if err := os.MkdirAll(base, 0o750); err != nil {
		return "", "", fmt.Errorf("create certificate directory: %w", err)
	}
	certificatePath := filepath.Join(base, "fullchain.pem")
	privateKeyPath := filepath.Join(base, "privkey.pem")
	if err := writeFileAtomic(certificatePath, bundle.CertificatePEM, 0o640); err != nil {
		return "", "", fmt.Errorf("write certificate: %w", err)
	}
	if err := writeFileAtomic(privateKeyPath, bundle.PrivateKeyPEM, 0o600); err != nil {
		return "", "", fmt.Errorf("write private key: %w", err)
	}
	return certificatePath, privateKeyPath, nil
}

// RemoveBundle deletes stored certificate files for the certificate id.
func RemoveBundle(dataDir string, id int64) error {
	path := filepath.Join(dataDir, "certificates", strconv.FormatInt(id, 10))
	if err := os.RemoveAll(path); err != nil {
		return fmt.Errorf("remove certificate files: %w", err)
	}
	return nil
}

func writeFileAtomic(path string, content []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".quietgateway-cert-*.tmp")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(mode); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(content); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}
