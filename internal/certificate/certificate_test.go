package certificate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidateDomainsNormalizesAndRejectsInvalidValues(t *testing.T) {
	domains, err := ValidateDomains([]string{" *.Example.COM ", "example.com", "example.com", "api.example.com"})
	if err != nil {
		t.Fatalf("validate domains: %v", err)
	}
	if len(domains) != 3 || domains[0] != "*.example.com" || domains[1] != "example.com" || domains[2] != "api.example.com" {
		t.Fatalf("unexpected normalized domains: %+v", domains)
	}
	if _, err := ValidateDomains(nil); err == nil {
		t.Fatal("expected empty domain list to be rejected")
	}
	if _, err := ValidateDomains([]string{"bad domain"}); err == nil {
		t.Fatal("expected invalid domain to be rejected")
	}
}

func TestValidateEmail(t *testing.T) {
	email, err := ValidateEmail(" Admin@Example.com ")
	if err != nil || email != "admin@example.com" {
		t.Fatalf("unexpected normalized email %q err=%v", email, err)
	}
	for _, value := range []string{"", "not-an-email", "a b@example.com", "a@@example.com"} {
		if _, err := ValidateEmail(value); err == nil {
			t.Fatalf("expected email %q to be rejected", value)
		}
	}
}

func TestCoversWildcardSemantics(t *testing.T) {
	patterns := []string{"*.example.com", "example.com", "exact.test.org"}
	for _, domain := range []string{"app.example.com", "example.com", "exact.test.org"} {
		if !Covers(patterns, domain) {
			t.Fatalf("expected %q to be covered", domain)
		}
	}
	for _, domain := range []string{"a.b.example.com", "other.example.org", "example.com.evil.test"} {
		if Covers(patterns, domain) {
			t.Fatalf("expected %q not to be covered", domain)
		}
	}
	if !Covers([]string{"*.example.com"}, "*.example.com") {
		t.Fatal("identical wildcard host pattern should be covered")
	}
	if !CoversAll(patterns, []string{"app.example.com", "example.com"}) {
		t.Fatal("expected all domains to be covered")
	}
	if CoversAll(patterns, []string{"app.example.com", "deep.app.example.com"}) {
		t.Fatal("expected uncovered subdomain to fail")
	}
}

func TestWriteAndRemoveBundle(t *testing.T) {
	dataDir := t.TempDir()
	certificatePath, keyPath, err := WriteBundle(dataDir, 42, Bundle{
		CertificatePEM: []byte("CERTIFICATE"),
		PrivateKeyPEM:  []byte("PRIVATE KEY"),
	})
	if err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	certificateInfo, err := os.Stat(certificatePath)
	if err != nil || certificateInfo.Mode().Perm() != 0o640 {
		t.Fatalf("unexpected certificate file info: %+v err=%v", certificateInfo, err)
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("unexpected key file info: %+v err=%v", keyInfo, err)
	}
	if _, _, err := WriteBundle(dataDir, 43, Bundle{}); err == nil {
		t.Fatal("expected incomplete bundle to be rejected")
	}
	if err := RemoveBundle(dataDir, 42); err != nil {
		t.Fatalf("remove bundle: %v", err)
	}
	if _, err := os.Stat(certificatePath); !os.IsNotExist(err) {
		t.Fatalf("expected certificate file to be removed, got %v", err)
	}
}

func TestLegoIssuerRequiresCloudflareToken(t *testing.T) {
	issuer := NewLegoIssuer(t.TempDir(), "", false, nil)
	_, err := issuer.Obtain(context.Background(), []string{"example.com"}, "admin@example.com")
	if !errors.Is(err, ErrProviderNotConfigured) {
		t.Fatalf("expected ErrProviderNotConfigured, got %v", err)
	}
	if issuer.Configured() {
		t.Fatal("issuer without a token must not be configured")
	}
	issuer.Configure("runtime-token", true, []string{"9.9.9.9:53"})
	if !issuer.Configured() {
		t.Fatal("issuer should be configured after runtime configuration")
	}
	snapshot := issuer.snapshot()
	if snapshot.apiToken != "runtime-token" || !snapshot.staging || len(snapshot.dnsResolvers) != 1 || snapshot.dnsResolvers[0] != "9.9.9.9:53" {
		t.Fatalf("unexpected runtime configuration snapshot: %+v", snapshot)
	}
}

func TestLoadOrCreateAccountKeyIsPersistentAndRestricted(t *testing.T) {
	dataDir := t.TempDir()
	first, err := loadOrCreateAccountKey(dataDir)
	if err != nil {
		t.Fatalf("create account key: %v", err)
	}
	path := filepath.Join(dataDir, "acme", "account.key")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat account key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected account key permissions 0600, got %o", info.Mode().Perm())
	}
	second, err := loadOrCreateAccountKey(dataDir)
	if err != nil {
		t.Fatalf("reload account key: %v", err)
	}
	if first == nil || second == nil {
		t.Fatal("account key must not be nil")
	}
	if _, _, err := certificateValidity([]byte("not pem")); err == nil {
		t.Fatal("expected invalid PEM chain to fail")
	}
}

func testBundle(notBefore, notAfter time.Time) Bundle {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     []string{"example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	return Bundle{
		CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		PrivateKeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		NotBefore:      notBefore,
		NotAfter:       notAfter,
	}
}

func TestCertificateValidityReadsLeafDates(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	bundle := testBundle(now.Add(-time.Hour), now.Add(24*time.Hour))
	notBefore, notAfter, err := certificateValidity(bundle.CertificatePEM)
	if err != nil {
		t.Fatalf("parse certificate validity: %v", err)
	}
	if !notBefore.Equal(bundle.NotBefore) || !notAfter.Equal(bundle.NotAfter) {
		t.Fatalf("unexpected validity dates: %v %v", notBefore, notAfter)
	}
}

func TestParseCustomBundleExtractsDomainsAndValidatesPair(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		DNSNames:     []string{"*.dhy.tr", "dhy.tr"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	bundle, domains, err := ParseCustomBundle(chain, keyPEM)
	if err != nil {
		t.Fatalf("parse custom bundle: %v", err)
	}
	if len(domains) != 2 || domains[0] != "*.dhy.tr" || domains[1] != "dhy.tr" {
		t.Fatalf("unexpected domains: %v", domains)
	}
	if bundle.NotAfter.IsZero() || bundle.NotBefore.IsZero() {
		t.Fatalf("validity dates missing: %+v", bundle)
	}
	if _, _, err := ParseCustomBundle(chain, []byte("not a key")); err == nil {
		t.Fatal("invalid key must be rejected")
	}
	if _, _, err := ParseCustomBundle([]byte("not a cert"), keyPEM); err == nil {
		t.Fatal("invalid certificate must be rejected")
	}
}

func TestParseCustomBundleAcceptsCombinedPEM(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(43),
		DNSNames:     []string{"*.dhy.tr", "dhy.tr"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	keyDER, _ := x509.MarshalECPrivateKey(key)
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	combined := append(append([]byte{}, chain...), keyPEM...)
	bundle, domains, err := ParseCustomBundle(combined, nil)
	if err != nil {
		t.Fatalf("parse combined PEM: %v", err)
	}
	if len(domains) != 2 || bundle.NotAfter.IsZero() {
		t.Fatalf("unexpected result: %v %+v", domains, bundle)
	}
	if strings.Contains(string(bundle.PrivateKeyPEM), "CERTIFICATE") {
		t.Fatal("key extraction must not include certificate blocks")
	}
	if _, _, err := ParseCustomBundle(chain, nil); err == nil {
		t.Fatal("certificate without key must be rejected")
	}
}
