package npmimport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brooqs/quietgateway/internal/certificate"
	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/store/sqlite"
)

func generateTestCertificate(t *testing.T, domains []string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: domains[0]},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		DNSNames:     domains,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func createNPMSourceDatabase(t *testing.T, certificates []map[string]any, hosts []map[string]any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "database.sqlite")
	database, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open source database: %v", err)
	}
	defer database.Close()
	schema := `
CREATE TABLE certificate (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    nice_name TEXT NOT NULL,
    domain_names TEXT NOT NULL,
    meta TEXT NOT NULL,
    is_deleted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE proxy_host (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain_names TEXT NOT NULL,
    forward_scheme TEXT NOT NULL DEFAULT 'http',
    forward_host TEXT NOT NULL,
    forward_port INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    certificate_id INTEGER NOT NULL DEFAULT 0,
    ssl_forced INTEGER NOT NULL DEFAULT 0,
    allow_websocket_upgrade INTEGER NOT NULL DEFAULT 0,
    advanced_config TEXT NOT NULL DEFAULT '',
    access_list_id INTEGER NOT NULL DEFAULT 0,
    caching_enabled INTEGER NOT NULL DEFAULT 0,
    block_exploits INTEGER NOT NULL DEFAULT 0,
    hsts_enabled INTEGER NOT NULL DEFAULT 0,
    hsts_subdomains INTEGER NOT NULL DEFAULT 0,
    http2_support INTEGER NOT NULL DEFAULT 0,
    trust_forwarded_proto INTEGER NOT NULL DEFAULT 0,
    locations TEXT NOT NULL DEFAULT '[]',
    is_deleted INTEGER NOT NULL DEFAULT 0
);`
	if _, err := database.Exec(schema); err != nil {
		t.Fatalf("create source schema: %v", err)
	}
	for _, row := range certificates {
		domainsJSON, _ := json.Marshal(row["domain_names"])
		metaJSON, _ := json.Marshal(row["meta"])
		if _, err := database.Exec(`INSERT INTO certificate (id, provider, nice_name, domain_names, meta, is_deleted) VALUES (?, ?, ?, ?, ?, ?)`,
			row["id"], row["provider"], row["nice_name"], string(domainsJSON), string(metaJSON), row["is_deleted"]); err != nil {
			t.Fatalf("insert source certificate: %v", err)
		}
	}
	for _, row := range hosts {
		domainsJSON, _ := json.Marshal(row["domain_names"])
		if _, err := database.Exec(`
INSERT INTO proxy_host (
    id, domain_names, forward_scheme, forward_host, forward_port, enabled,
    certificate_id, ssl_forced, allow_websocket_upgrade, advanced_config,
    access_list_id, caching_enabled, block_exploits, hsts_enabled, hsts_subdomains,
    http2_support, trust_forwarded_proto, locations, is_deleted
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			row["id"], string(domainsJSON), stringValue(row["forward_scheme"], "http"), row["forward_host"], row["forward_port"], row["enabled"],
			row["certificate_id"], row["ssl_forced"], row["allow_websocket_upgrade"], row["advanced_config"],
			row["access_list_id"], row["caching_enabled"], row["block_exploits"], row["hsts_enabled"], row["hsts_subdomains"],
			row["http2_support"], row["trust_forwarded_proto"], stringValue(row["locations"], "[]"), row["is_deleted"]); err != nil {
			t.Fatalf("insert source proxy host: %v", err)
		}
	}
	return path
}

func stringValue(value any, fallback string) string {
	if value == nil {
		return fallback
	}
	if text, ok := value.(string); ok {
		return text
	}
	return fallback
}

func openTargetDatabase(t *testing.T) (*sqlite.DB, string) {
	t.Helper()
	dataDir := t.TempDir()
	database, err := sqlite.Open(dataDir)
	if err != nil {
		t.Fatalf("open target database: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	if err := database.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate target database: %v", err)
	}
	return database, dataDir
}

func TestImportNPMHostsCertificatesAndWarnings(t *testing.T) {
	certPEM, keyPEM := generateTestCertificate(t, []string{"*.custom.test", "custom.test"})
	sourcePath := createNPMSourceDatabase(t,
		[]map[string]any{
			{
				"id": 1, "provider": "letsencrypt", "nice_name": "Wildcard example", "domain_names": []string{"*.example.com"},
				"meta": map[string]any{
					"letsencrypt_email":        "acme@example.com",
					"dns_provider":             "cloudflare",
					"dns_provider_credentials": "secret-token-must-not-be-imported",
				},
				"is_deleted": 0,
			},
			{
				"id": 2, "provider": "other", "nice_name": "Custom cert", "domain_names": []string{"wrong.invalid"},
				"meta": map[string]any{
					"certificate":     string(certPEM),
					"certificate_key": string(keyPEM),
				},
				"is_deleted": 0,
			},
			{
				"id": 3, "provider": "letsencrypt", "nice_name": "Deleted cert", "domain_names": []string{"*.deleted.test"},
				"meta": map[string]any{}, "is_deleted": 1,
			},
		},
		[]map[string]any{
			{
				"id": 1, "domain_names": []string{"app.example.com"}, "forward_host": "10.0.0.1", "forward_port": 8080,
				"enabled": 1, "certificate_id": 1, "ssl_forced": 1, "allow_websocket_upgrade": 1, "advanced_config": "proxy_read_timeout 120s;",
				"access_list_id": 0, "caching_enabled": 0, "block_exploits": 0, "hsts_enabled": 0, "hsts_subdomains": 0,
				"http2_support": 0, "trust_forwarded_proto": 0, "locations": "[]", "is_deleted": 0,
			},
			{
				"id": 2, "domain_names": []string{"custom.test"}, "forward_host": "10.0.0.2", "forward_port": 80,
				"enabled": 1, "certificate_id": 2, "ssl_forced": 1, "allow_websocket_upgrade": 0, "advanced_config": "",
				"access_list_id": 0, "caching_enabled": 1, "block_exploits": 0, "hsts_enabled": 0, "hsts_subdomains": 0,
				"http2_support": 0, "trust_forwarded_proto": 0, "locations": "[]", "is_deleted": 0,
			},
			{
				"id": 3, "domain_names": []string{"deleted.example.com"}, "forward_host": "10.0.0.3", "forward_port": 80,
				"enabled": 1, "certificate_id": 0, "ssl_forced": 0, "allow_websocket_upgrade": 0, "advanced_config": "",
				"access_list_id": 0, "caching_enabled": 0, "block_exploits": 0, "hsts_enabled": 0, "hsts_subdomains": 0,
				"http2_support": 0, "trust_forwarded_proto": 0, "locations": "[]", "is_deleted": 1,
			},
			{
				"id": 4, "domain_names": []string{"unsafe-advanced.example.com"}, "forward_host": "10.0.0.4", "forward_port": 80,
				"enabled": 1, "certificate_id": 0, "ssl_forced": 0, "allow_websocket_upgrade": 0, "advanced_config": "proxy_pass http://evil.example;",
				"access_list_id": 0, "caching_enabled": 0, "block_exploits": 0, "hsts_enabled": 0, "hsts_subdomains": 0,
				"http2_support": 0, "trust_forwarded_proto": 0, "locations": "[]", "is_deleted": 0,
			},
			{
				"id": 5, "domain_names": []string{"custom.test"}, "forward_host": "10.0.0.5", "forward_port": 80,
				"enabled": 1, "certificate_id": 0, "ssl_forced": 0, "allow_websocket_upgrade": 0, "advanced_config": "",
				"access_list_id": 0, "caching_enabled": 0, "block_exploits": 0, "hsts_enabled": 0, "hsts_subdomains": 0,
				"http2_support": 0, "trust_forwarded_proto": 0, "locations": "[]", "is_deleted": 0,
			},
			{
				"id": 6, "domain_names": []string{"bad-forward.example.com"}, "forward_host": "http://10.0.0.6", "forward_port": 80,
				"enabled": 1, "certificate_id": 0, "ssl_forced": 0, "allow_websocket_upgrade": 0, "advanced_config": "",
				"access_list_id": 0, "caching_enabled": 0, "block_exploits": 0, "hsts_enabled": 0, "hsts_subdomains": 0,
				"http2_support": 0, "trust_forwarded_proto": 0, "locations": "[]", "is_deleted": 0,
			},
			{
				"id": 7, "domain_names": []string{"api.custom.test"}, "forward_host": "10.0.0.7", "forward_port": 443, "forward_scheme": "https",
				"enabled": 0, "certificate_id": 2, "ssl_forced": 0, "allow_websocket_upgrade": 0, "advanced_config": "",
				"access_list_id": 0, "caching_enabled": 0, "block_exploits": 0, "hsts_enabled": 0, "hsts_subdomains": 0,
				"http2_support": 0, "trust_forwarded_proto": 0, "locations": `[{"path":"/admin"}]`, "is_deleted": 0,
			},
		},
	)

	target, dataDir := openTargetDatabase(t)
	dryReport, err := Run(context.Background(), target, Options{SourcePath: sourcePath, DataDir: dataDir, DefaultEmail: "admin@example.com", DryRun: true})
	if err != nil {
		t.Fatalf("dry-run import: %v", err)
	}
	if dryReport.HostsImported != 4 || dryReport.CertificatesImported != 1 || dryReport.CertificatesPending != 1 {
		t.Fatalf("unexpected dry-run report: %+v", dryReport)
	}
	if hosts, _ := target.ListProxyHosts(context.Background()); len(hosts) != 0 {
		t.Fatalf("dry run wrote proxy hosts: %+v", hosts)
	}
	if certificates, _ := target.ListCertificates(context.Background()); len(certificates) != 0 {
		t.Fatalf("dry run wrote certificates: %+v", certificates)
	}

	report, err := Run(context.Background(), target, Options{SourcePath: sourcePath, DataDir: dataDir, DefaultEmail: "admin@example.com"})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if report.HostsScanned != 6 || report.HostsImported != 4 || report.HostsSkipped != 2 {
		t.Fatalf("unexpected host report: %+v", report)
	}
	if report.CertificatesScanned != 2 || report.CertificatesImported != 1 || report.CertificatesPending != 1 || report.CertificatesSkipped != 0 {
		t.Fatalf("unexpected certificate report: %+v", report)
	}
	if len(dryReport.Hosts) != 6 || len(report.Hosts) != 6 {
		t.Fatalf("expected one preview candidate per active host, dry=%d actual=%d", len(dryReport.Hosts), len(report.Hosts))
	}
	candidates := make(map[int64]HostCandidate)
	for _, candidate := range dryReport.Hosts {
		candidates[candidate.ID] = candidate
	}
	if !candidates[1].Importable || candidates[1].CertificateAvailable || len(candidates[1].Warnings) == 0 {
		t.Fatalf("expected importable host with pending certificate warning: %+v", candidates[1])
	}
	if !candidates[2].Importable || !candidates[2].CertificateAvailable || len(candidates[2].Warnings) == 0 {
		t.Fatalf("expected importable host with custom certificate and unsupported-feature warning: %+v", candidates[2])
	}
	if !candidates[4].Importable || candidates[4].CertificateAvailable || len(candidates[4].Warnings) == 0 {
		t.Fatalf("expected unsafe advanced config host to be importable after skipping config: %+v", candidates[4])
	}
	if candidates[5].Importable || candidates[5].Reason == "" {
		t.Fatalf("expected duplicate host to be non-importable: %+v", candidates[5])
	}
	if candidates[6].Importable || candidates[6].Reason == "" {
		t.Fatalf("expected invalid forward host to be non-importable: %+v", candidates[6])
	}
	if !candidates[7].Importable || !candidates[7].CertificateAvailable || len(candidates[7].Warnings) == 0 {
		t.Fatalf("expected wildcard-covered host with unsupported locations warning: %+v", candidates[7])
	}
	if len(report.Warnings) == 0 {
		t.Fatal("expected import warnings")
	}
	warnings := strings.Join(report.Warnings, "\n")
	for _, expected := range []string{
		"references certificate #1 which needs renewal",
		"advanced_config was skipped",
		"unsupported Nginx Proxy Manager features were not imported",
		"already exists in target proxy host",
		"skipped:",
	} {
		if !strings.Contains(warnings, expected) {
			t.Fatalf("expected warning %q in:\n%s", expected, warnings)
		}
	}
	if strings.Contains(warnings, "secret-token-must-not-be-imported") {
		t.Fatal("DNS provider credentials leaked into import report")
	}

	hosts, err := target.ListProxyHosts(context.Background())
	if err != nil {
		t.Fatalf("list imported hosts: %v", err)
	}
	if len(hosts) != 4 {
		t.Fatalf("expected 4 imported hosts, got %d: %+v", len(hosts), hosts)
	}
	byDomain := make(map[string]model.ProxyHost)
	for _, host := range hosts {
		if len(host.DomainNames) > 0 {
			byDomain[host.DomainNames[0]] = host
		}
	}
	placeholderHost := byDomain["app.example.com"]
	if placeholderHost.CertificateID != nil || placeholderHost.ForceSSL || !placeholderHost.WebSocketEnabled || placeholderHost.AdvancedConfig != "proxy_read_timeout 120s;" {
		t.Fatalf("unexpected placeholder-cert host: %+v", placeholderHost)
	}
	customHost := byDomain["custom.test"]
	if customHost.CertificateID == nil || !customHost.ForceSSL || customHost.ForwardHost != "10.0.0.2" {
		t.Fatalf("custom certificate host was not imported with TLS: %+v", customHost)
	}
	apiHost := byDomain["api.custom.test"]
	if apiHost.CertificateID == nil || customHost.CertificateID == nil || *apiHost.CertificateID != *customHost.CertificateID || apiHost.ForceSSL || apiHost.Enabled {
		t.Fatalf("unexpected second custom certificate host: %+v", apiHost)
	}
	unsafeHost := byDomain["unsafe-advanced.example.com"]
	if unsafeHost.AdvancedConfig != "" {
		t.Fatalf("unsafe advanced config was imported: %+v", unsafeHost)
	}

	certificates, err := target.ListCertificates(context.Background())
	if err != nil {
		t.Fatalf("list imported certificates: %v", err)
	}
	if len(certificates) != 2 {
		t.Fatalf("expected 2 imported certificates, got %d", len(certificates))
	}
	var pendingCert, customCert model.Certificate
	for _, cert := range certificates {
		switch cert.Status {
		case certificate.StatusError:
			pendingCert = cert
		case certificate.StatusIssued:
			customCert = cert
		}
	}
	if pendingCert.Name != "Wildcard example" || pendingCert.Provider != certificate.ProviderCloudflare || pendingCert.Email != "acme@example.com" {
		t.Fatalf("unexpected pending certificate: %+v", pendingCert)
	}
	if len(pendingCert.Domains) != 1 || pendingCert.Domains[0] != "*.example.com" {
		t.Fatalf("unexpected pending certificate domains: %+v", pendingCert.Domains)
	}
	if customCert.Provider != certificate.ProviderImported || len(customCert.Domains) != 2 || customCert.Domains[0] != "*.custom.test" {
		t.Fatalf("unexpected custom certificate: %+v", customCert)
	}
	if _, err := os.Stat(customCert.CertificatePath); err != nil {
		t.Fatalf("custom certificate file missing: %v", err)
	}
	if _, err := os.Stat(customCert.PrivateKeyPath); err != nil {
		t.Fatalf("custom private key file missing: %v", err)
	}

	rerun, err := Run(context.Background(), target, Options{SourcePath: sourcePath, DataDir: dataDir, DefaultEmail: "admin@example.com"})
	if err != nil {
		t.Fatalf("rerun import: %v", err)
	}
	if rerun.HostsImported != 0 || rerun.HostsSkipped != 6 || rerun.CertificatesImported != 0 || rerun.CertificatesSkipped != 2 {
		t.Fatalf("rerun was not idempotent: %+v", rerun)
	}
}

func TestImportNPMImportsLetsEncryptFilesAndAssignsCertificate(t *testing.T) {
	certPEM, keyPEM := generateTestCertificate(t, []string{"*.example.com", "example.com"})
	sourcePath := createNPMSourceDatabase(t,
		[]map[string]any{
			{
				"id": 10, "provider": "letsencrypt", "nice_name": "*.example.com", "domain_names": []string{"*.example.com", "example.com"},
				"meta": map[string]any{"letsencrypt_email": "acme@example.com", "dns_provider": "cloudflare"}, "is_deleted": 0,
			},
		},
		[]map[string]any{
			{
				"id": 20, "domain_names": []string{"app.example.com", "example.com"}, "forward_host": "10.0.0.20", "forward_port": 80,
				"enabled": 1, "certificate_id": 10, "ssl_forced": 1, "allow_websocket_upgrade": 0, "advanced_config": "",
				"access_list_id": 0, "caching_enabled": 0, "block_exploits": 0, "hsts_enabled": 0, "hsts_subdomains": 0,
				"http2_support": 0, "trust_forwarded_proto": 0, "locations": "[]", "is_deleted": 0,
			},
		},
	)
	letsEncryptRoot := filepath.Join(t.TempDir(), "letsencrypt")
	liveDir := filepath.Join(letsEncryptRoot, "live", "npm-10")
	if err := os.MkdirAll(liveDir, 0o750); err != nil {
		t.Fatalf("create let's encrypt live directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(liveDir, "fullchain.pem"), certPEM, 0o640); err != nil {
		t.Fatalf("write certificate file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(liveDir, "privkey.pem"), keyPEM, 0o600); err != nil {
		t.Fatalf("write private key file: %v", err)
	}

	target, dataDir := openTargetDatabase(t)
	report, err := Run(context.Background(), target, Options{
		SourcePath:     sourcePath,
		DataDir:        dataDir,
		DefaultEmail:   "admin@example.com",
		LetsEncryptDir: letsEncryptRoot,
	})
	if err != nil {
		t.Fatalf("import with Let's Encrypt files: %v", err)
	}
	if report.CertificatesImported != 1 || report.CertificatesPending != 0 || report.HostsImported != 1 || report.HostsSkipped != 0 {
		t.Fatalf("unexpected report: %+v", report)
	}
	certificates, err := target.ListCertificates(context.Background())
	if err != nil || len(certificates) != 1 {
		t.Fatalf("list imported certificates: %+v err=%v", certificates, err)
	}
	importedCert := certificates[0]
	if importedCert.Provider != certificate.ProviderLetsEncrypt || importedCert.Status != certificate.StatusIssued {
		t.Fatalf("unexpected imported Let's Encrypt certificate: %+v", importedCert)
	}
	if _, err := os.Stat(importedCert.CertificatePath); err != nil {
		t.Fatalf("imported certificate file missing: %v", err)
	}
	hosts, err := target.ListProxyHosts(context.Background())
	if err != nil || len(hosts) != 1 {
		t.Fatalf("list imported hosts: %+v err=%v", hosts, err)
	}
	host := hosts[0]
	if host.CertificateID == nil || *host.CertificateID != importedCert.ID || !host.ForceSSL {
		t.Fatalf("Let's Encrypt certificate was not assigned to host: %+v", host)
	}
	if host.SSLCertificatePath != importedCert.CertificatePath || host.SSLPrivateKeyPath != importedCert.PrivateKeyPath {
		t.Fatalf("host did not receive joined certificate paths: %+v", host)
	}
}
