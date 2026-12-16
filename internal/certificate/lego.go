package certificate

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	legocertificate "github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/registration"
)

// LegoIssuer obtains Let's Encrypt certificates using Cloudflare DNS-01.
type LegoIssuer struct {
	mu           sync.Mutex
	configMu     sync.RWMutex
	dataDir      string
	apiToken     string
	staging      bool
	dnsResolvers []string
}

// NewLegoIssuer creates a Cloudflare DNS-01 ACME issuer.
func NewLegoIssuer(dataDir, apiToken string, staging bool, dnsResolvers []string) *LegoIssuer {
	return &LegoIssuer{
		dataDir:      dataDir,
		apiToken:     strings.TrimSpace(apiToken),
		staging:      staging,
		dnsResolvers: append([]string(nil), dnsResolvers...),
	}
}

// Configure updates provider settings for subsequent certificate requests.
func (i *LegoIssuer) Configure(token string, staging bool, dnsResolvers []string) {
	i.configMu.Lock()
	defer i.configMu.Unlock()
	i.apiToken = strings.TrimSpace(token)
	i.staging = staging
	i.dnsResolvers = append([]string(nil), dnsResolvers...)
}

// Configured reports whether a Cloudflare API token is available.
func (i *LegoIssuer) Configured() bool {
	i.configMu.RLock()
	defer i.configMu.RUnlock()
	return i.apiToken != ""
}

type legoConfigSnapshot struct {
	apiToken     string
	staging      bool
	dnsResolvers []string
}

func (i *LegoIssuer) snapshot() legoConfigSnapshot {
	i.configMu.RLock()
	defer i.configMu.RUnlock()
	return legoConfigSnapshot{
		apiToken:     i.apiToken,
		staging:      i.staging,
		dnsResolvers: append([]string(nil), i.dnsResolvers...),
	}
}

type acmeUser struct {
	email        string
	key          crypto.PrivateKey
	registration *registration.Resource
}

func (u *acmeUser) GetEmail() string { return u.email }
func (u *acmeUser) GetRegistration() *registration.Resource {
	return u.registration
}
func (u *acmeUser) GetPrivateKey() crypto.PrivateKey { return u.key }

// Obtain requests a certificate for the supplied domains.
func (i *LegoIssuer) Obtain(ctx context.Context, domains []string, email string) (Bundle, error) {
	providerSettings := i.snapshot()
	if providerSettings.apiToken == "" {
		return Bundle{}, ErrProviderNotConfigured
	}
	if err := ctx.Err(); err != nil {
		return Bundle{}, err
	}
	if i.dataDir == "" {
		return Bundle{}, errors.New("ACME data directory is not configured")
	}

	i.mu.Lock()
	defer i.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return Bundle{}, err
	}
	accountKey, err := loadOrCreateAccountKey(i.dataDir)
	if err != nil {
		return Bundle{}, fmt.Errorf("prepare ACME account key: %w", err)
	}
	user := &acmeUser{email: email, key: accountKey}
	config := lego.NewConfig(user)
	if providerSettings.staging {
		config.CADirURL = lego.LEDirectoryStaging
	} else {
		config.CADirURL = lego.LEDirectoryProduction
	}
	config.UserAgent = "quietgateway"
	config.Certificate.Timeout = 2 * time.Minute

	providerConfig := cloudflare.NewDefaultConfig()
	providerConfig.AuthToken = providerSettings.apiToken
	providerConfig.PropagationTimeout = 2 * time.Minute
	provider, err := cloudflare.NewDNSProviderConfig(providerConfig)
	if err != nil {
		return Bundle{}, i.safeError(fmt.Errorf("configure Cloudflare DNS provider: %w", err), providerSettings.apiToken)
	}

	client, err := lego.NewClient(config)
	if err != nil {
		return Bundle{}, i.safeError(fmt.Errorf("create ACME client: %w", err), providerSettings.apiToken)
	}
	dnsOptions := make([]dns01.ChallengeOption, 0, 1)
	if len(providerSettings.dnsResolvers) > 0 {
		dnsOptions = append(dnsOptions, dns01.AddRecursiveNameservers(append([]string(nil), providerSettings.dnsResolvers...)))
	}
	if err := client.Challenge.SetDNS01Provider(provider, dnsOptions...); err != nil {
		return Bundle{}, i.safeError(fmt.Errorf("configure DNS-01 challenge: %w", err), providerSettings.apiToken)
	}
	resource, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		return Bundle{}, i.safeError(fmt.Errorf("register ACME account: %w", err), providerSettings.apiToken)
	}
	user.registration = resource

	certificateResource, err := client.Certificate.Obtain(legocertificate.ObtainRequest{
		Domains: append([]string(nil), domains...),
		Bundle:  true,
	})
	if err != nil {
		return Bundle{}, i.safeError(fmt.Errorf("obtain certificate: %w", err), providerSettings.apiToken)
	}
	if len(certificateResource.Certificate) == 0 || len(certificateResource.PrivateKey) == 0 {
		return Bundle{}, errors.New("ACME server returned an incomplete certificate bundle")
	}
	notBefore, notAfter, err := certificateValidity(certificateResource.Certificate)
	if err != nil {
		return Bundle{}, err
	}
	if err := ctx.Err(); err != nil {
		return Bundle{}, err
	}
	return Bundle{
		CertificatePEM: certificateResource.Certificate,
		PrivateKeyPEM:  certificateResource.PrivateKey,
		NotBefore:      notBefore,
		NotAfter:       notAfter,
	}, nil
}

func (i *LegoIssuer) safeError(err error, apiToken string) error {
	message := err.Error()
	if apiToken != "" {
		message = strings.ReplaceAll(message, apiToken, "[redacted]")
	}
	if len(message) > 2000 {
		message = message[:2000] + "..."
	}
	return errors.New(message)
}

func certificateValidity(chainPEM []byte) (time.Time, time.Time, error) {
	block, _ := pem.Decode(chainPEM)
	if block == nil {
		return time.Time{}, time.Time{}, errors.New("ACME certificate is not valid PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("parse ACME certificate: %w", err)
	}
	return leaf.NotBefore.UTC(), leaf.NotAfter.UTC(), nil
}

func loadOrCreateAccountKey(dataDir string) (crypto.PrivateKey, error) {
	directory, err := filepath.Abs(filepath.Join(dataDir, "acme"))
	if err != nil {
		return nil, fmt.Errorf("resolve ACME directory: %w", err)
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, fmt.Errorf("create ACME directory: %w", err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return nil, fmt.Errorf("restrict ACME directory permissions: %w", err)
	}
	path := filepath.Join(directory, "account.key")
	content, err := os.ReadFile(path)
	if err == nil {
		key, parseErr := parsePrivateKeyPEM(content)
		if parseErr != nil {
			return nil, fmt.Errorf("parse ACME account key: %w", parseErr)
		}
		return key, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read ACME account key: %w", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ACME account key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encode ACME account key: %w", err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := writeFileAtomic(path, encoded, 0o600); err != nil {
		return nil, fmt.Errorf("write ACME account key: %w", err)
	}
	return key, nil
}

func parsePrivateKeyPEM(content []byte) (crypto.PrivateKey, error) {
	block, _ := pem.Decode(content)
	if block == nil {
		return nil, errors.New("private key is not valid PEM")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, errors.New("unsupported private key format")
}

var (
	_ Issuer             = (*LegoIssuer)(nil)
	_ ConfigurableIssuer = (*LegoIssuer)(nil)
)
