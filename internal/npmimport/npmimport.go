// Package npmimport imports active proxy hosts and certificate metadata from
// an Nginx Proxy Manager SQLite database into quietgateway.
package npmimport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/brooqs/quietgateway/internal/certificate"
	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/proxyhost"
	"github.com/brooqs/quietgateway/internal/store"
	_ "modernc.org/sqlite"
)

const pendingCertificateMessage = "Imported from Nginx Proxy Manager without certificate files; renew this certificate to issue it with quietgateway"

// Options configures an import from Nginx Proxy Manager.
type Options struct {
	SourcePath      string
	DataDir         string
	DefaultEmail    string
	LetsEncryptDir  string
	DryRun          bool
	SelectedHostIDs []int64
}

// HostCandidate describes one active Nginx Proxy Manager proxy host and how
// it would be imported. It is used by the web preview/selection flow.
type HostCandidate struct {
	ID                   int64    `json:"id"`
	Name                 string   `json:"name"`
	DomainNames          []string `json:"domainNames"`
	ForwardScheme        string   `json:"forwardScheme"`
	ForwardHost          string   `json:"forwardHost"`
	ForwardPort          int      `json:"forwardPort"`
	Enabled              bool     `json:"enabled"`
	WebSocketEnabled     bool     `json:"webSocketEnabled"`
	CertificateID        int64    `json:"certificateId,omitempty"`
	CertificateName      string   `json:"certificateName,omitempty"`
	CertificateAvailable bool     `json:"certificateAvailable"`
	ForceSSL             bool     `json:"forceSSL"`
	Importable           bool     `json:"importable"`
	Reason               string   `json:"reason,omitempty"`
	Warnings             []string `json:"warnings,omitempty"`
}

// Report summarizes the import result.
type Report struct {
	DryRun               bool            `json:"dryRun,omitempty"`
	HostsScanned         int             `json:"hostsScanned"`
	HostsImported        int             `json:"hostsImported"`
	HostsSkipped         int             `json:"hostsSkipped"`
	CertificatesScanned  int             `json:"certificatesScanned"`
	CertificatesImported int             `json:"certificatesImported"`
	CertificatesPending  int             `json:"certificatesPending"`
	CertificatesSkipped  int             `json:"certificatesSkipped"`
	Warnings             []string        `json:"warnings"`
	Hosts                []HostCandidate `json:"hosts"`
}

type certificateMeta struct {
	Email                   string `json:"letsencrypt_email"`
	Certificate             string `json:"certificate"`
	CertificateKey          string `json:"certificate_key"`
	IntermediateCertificate string `json:"intermediate_certificate"`
}

type sourceCertificate struct {
	ID          int64
	Provider    string
	NiceName    string
	DomainNames []string
	Meta        certificateMeta
}

type sourceProxyHost struct {
	ID                  int64
	DomainNames         []string
	ForwardScheme       string
	ForwardHost         string
	ForwardPort         int
	Enabled             bool
	CertificateID       int64
	SSLForced           bool
	AllowWebSocket      bool
	AdvancedConfig      string
	AccessListID        int64
	CachingEnabled      bool
	BlockExploits       bool
	HSTSenabled         bool
	HSTSSubdomains      bool
	HTTP2Support        bool
	TrustForwardedProto bool
	LocationCount       int64
}

type certificateState struct {
	targetID  int64
	available bool
	domains   []string
}

// Run imports active proxy hosts and certificates from the source Nginx Proxy
// Manager database into the target store and data directory.
func Run(ctx context.Context, target store.Store, options Options) (Report, error) {
	report := Report{DryRun: options.DryRun}
	sourcePath := strings.TrimSpace(options.SourcePath)
	if sourcePath == "" {
		return report, errors.New("source Nginx Proxy Manager database path is required")
	}
	dataDir := strings.TrimSpace(options.DataDir)
	if dataDir == "" && !options.DryRun {
		return report, errors.New("target data directory is required")
	}
	defaultEmail, err := certificate.ValidateEmail(options.DefaultEmail)
	if err != nil {
		return report, fmt.Errorf("default ACME email: %w", err)
	}

	source, err := openSourceDatabase(sourcePath)
	if err != nil {
		return report, err
	}
	defer source.Close()

	sourceCertificates, err := readSourceCertificates(ctx, source)
	if err != nil {
		return report, err
	}
	sourceHosts, err := readSourceProxyHosts(ctx, source)
	if err != nil {
		return report, err
	}
	report.CertificatesScanned = len(sourceCertificates)
	report.HostsScanned = len(sourceHosts)

	existingCertificates, err := target.ListCertificates(ctx)
	if err != nil {
		return report, fmt.Errorf("list existing target certificates: %w", err)
	}
	existingCertificateByKey := make(map[string]model.Certificate, len(existingCertificates))
	for _, existing := range existingCertificates {
		existingCertificateByKey[certificateLookupKey(existing.Name, existing.Domains)] = existing
	}
	existingHosts, err := target.ListProxyHosts(ctx)
	if err != nil {
		return report, fmt.Errorf("list existing target proxy hosts: %w", err)
	}
	existingDomains := make(map[string]int64)
	for _, host := range existingHosts {
		for _, domain := range host.DomainNames {
			existingDomains[strings.ToLower(domain)] = host.ID
		}
	}

	letsEncryptLiveDir, err := resolveLetsEncryptLiveDir(options.LetsEncryptDir)
	if err != nil {
		return report, err
	}

	// No capacity hint on purpose: the row count comes from the uploaded
	// (size-capped) source database, and a growth-hinted map here was
	// flagged as an attacker-influenced allocation; Go's incremental
	// growth is cheap enough for import-sized workloads.
	certificateStates := make(map[int64]certificateState)
	for _, sourceCertificate := range sourceCertificates {
		var letsEncryptBundle *certificate.Bundle
		var letsEncryptDomains []string
		if sourceCertificate.Provider == "letsencrypt" && letsEncryptLiveDir != "" {
			letsEncryptDomains, letsEncryptBundle, err = readLetsEncryptBundle(letsEncryptLiveDir, sourceCertificate.ID)
			if err != nil {
				report.Warnings = append(report.Warnings, fmt.Sprintf("certificate #%d (%s): Let's Encrypt files could not be imported: %v; falling back to renewal placeholder", sourceCertificate.ID, sourceCertificate.NiceName, err))
				letsEncryptBundle = nil
			}
		}
		modelCertificate, bundle, buildErr := buildImportedCertificate(sourceCertificate, defaultEmail, letsEncryptDomains, letsEncryptBundle)
		if buildErr != nil {
			report.CertificatesSkipped++
			report.Warnings = append(report.Warnings, fmt.Sprintf("certificate #%d (%s): skipped: %v", sourceCertificate.ID, sourceCertificate.NiceName, buildErr))
			continue
		}
		lookupKey := certificateLookupKey(modelCertificate.Name, modelCertificate.Domains)
		if existing, ok := existingCertificateByKey[lookupKey]; ok {
			state := certificateState{
				targetID:  existing.ID,
				available: existing.Status == certificate.StatusIssued && existing.CertificatePath != "" && existing.PrivateKeyPath != "",
				domains:   modelCertificate.Domains,
			}
			if !options.DryRun && bundle != nil && existing.Status != certificate.StatusIssued {
				if err := storeReplacementBundle(ctx, target, dataDir, existing.ID, modelCertificate, *bundle); err != nil {
					report.CertificatesSkipped++
					report.Warnings = append(report.Warnings, fmt.Sprintf("certificate #%d (%s): existing record could not be updated: %v", sourceCertificate.ID, sourceCertificate.NiceName, err))
					continue
				}
				state.available = true
				report.CertificatesImported++
			} else {
				report.CertificatesSkipped++
			}
			certificateStates[sourceCertificate.ID] = state
			continue
		}
		if bundle != nil {
			state := certificateState{available: true, domains: modelCertificate.Domains, targetID: 1}
			if !options.DryRun {
				created, err := target.CreateCertificate(ctx, modelCertificate)
				if err != nil {
					report.CertificatesSkipped++
					report.Warnings = append(report.Warnings, fmt.Sprintf("certificate #%d (%s): create failed: %v", sourceCertificate.ID, sourceCertificate.NiceName, err))
					continue
				}
				if err := storeReplacementBundle(ctx, target, dataDir, created.ID, modelCertificate, *bundle); err != nil {
					_ = target.DeleteCertificate(ctx, created.ID)
					report.CertificatesSkipped++
					report.Warnings = append(report.Warnings, fmt.Sprintf("certificate #%d (%s): file storage failed: %v", sourceCertificate.ID, sourceCertificate.NiceName, err))
					continue
				}
				state.targetID = created.ID
				existingCertificateByKey[lookupKey] = model.Certificate{ID: created.ID, Name: modelCertificate.Name, Domains: modelCertificate.Domains, Status: certificate.StatusIssued, CertificatePath: "imported", PrivateKeyPath: "imported"}
			}
			report.CertificatesImported++
			certificateStates[sourceCertificate.ID] = state
			continue
		}
		// A metadata-only certificate is kept as a failed record so the UI can
		// show it and let the administrator issue it with quietgateway later.
		state := certificateState{available: false, domains: modelCertificate.Domains}
		if !options.DryRun {
			created, err := target.CreateCertificate(ctx, modelCertificate)
			if err != nil {
				report.CertificatesSkipped++
				report.Warnings = append(report.Warnings, fmt.Sprintf("certificate #%d (%s): create failed: %v", sourceCertificate.ID, sourceCertificate.NiceName, err))
				continue
			}
			state.targetID = created.ID
			existingCertificateByKey[lookupKey] = created
		}
		report.CertificatesPending++
		certificateStates[sourceCertificate.ID] = state
	}

	var selectedHosts map[int64]bool
	if options.SelectedHostIDs != nil {
		selectedHosts = make(map[int64]bool, len(options.SelectedHostIDs))
		for _, id := range options.SelectedHostIDs {
			selectedHosts[id] = true
		}
	}
	certificateNames := make(map[int64]string, len(sourceCertificates))
	for _, sourceCertificate := range sourceCertificates {
		name := sourceCertificate.NiceName
		if name == "" && len(sourceCertificate.DomainNames) > 0 {
			name = sourceCertificate.DomainNames[0]
		}
		certificateNames[sourceCertificate.ID] = name
	}

	seenSourceDomains := make(map[string]int64)
	for _, sourceHost := range sourceHosts {
		if selectedHosts != nil && !selectedHosts[sourceHost.ID] {
			continue
		}
		hostName := sourceHost.DisplayName()
		candidate := HostCandidate{
			ID:               sourceHost.ID,
			Name:             hostName,
			DomainNames:      append([]string(nil), sourceHost.DomainNames...),
			ForwardScheme:    sourceHost.ForwardScheme,
			ForwardHost:      sourceHost.ForwardHost,
			ForwardPort:      sourceHost.ForwardPort,
			Enabled:          sourceHost.Enabled,
			WebSocketEnabled: sourceHost.AllowWebSocket,
			CertificateID:    sourceHost.CertificateID,
			CertificateName:  certificateNames[sourceHost.CertificateID],
		}
		appendCandidate := func() {
			candidate.Warnings = append([]string(nil), candidate.Warnings...)
			report.Hosts = append(report.Hosts, candidate)
		}

		skipReason := ""
		for _, domain := range sourceHost.DomainNames {
			lowerDomain := strings.ToLower(domain)
			if existingID, exists := existingDomains[lowerDomain]; exists {
				skipReason = fmt.Sprintf("domain %q already exists in target proxy host #%d", domain, existingID)
				break
			}
			if existingID, exists := seenSourceDomains[lowerDomain]; exists {
				skipReason = fmt.Sprintf("domain %q duplicates active source proxy host #%d", domain, existingID)
				break
			}
		}
		if skipReason != "" {
			report.HostsSkipped++
			candidate.Reason = skipReason
			report.Warnings = append(report.Warnings, fmt.Sprintf("proxy host #%d (%s): skipped: %s", sourceHost.ID, hostName, skipReason))
			appendCandidate()
			continue
		}

		host := model.ProxyHost{
			Name:             hostName,
			DomainNames:      sourceHost.DomainNames,
			ForwardScheme:    sourceHost.ForwardScheme,
			ForwardHost:      sourceHost.ForwardHost,
			ForwardPort:      sourceHost.ForwardPort,
			WebSocketEnabled: sourceHost.AllowWebSocket,
			Enabled:          sourceHost.Enabled,
			CertificateID:    nil,
			ForceSSL:         false,
			AdvancedConfig:   sourceHost.AdvancedConfig,
			CustomHeaders:    []model.ProxyHeader{},
		}

		certificateWarning := ""
		if sourceHost.CertificateID > 0 {
			state, exists := certificateStates[sourceHost.CertificateID]
			switch {
			case !exists:
				certificateWarning = fmt.Sprintf("references certificate #%d which was not imported", sourceHost.CertificateID)
			case !state.available:
				certificateWarning = fmt.Sprintf("references certificate #%d which needs renewal before it can be assigned", sourceHost.CertificateID)
			case !certificate.CoversAll(state.domains, sourceHost.DomainNames):
				certificateWarning = fmt.Sprintf("references certificate #%d which does not cover all host domains", sourceHost.CertificateID)
			default:
				targetCertificateID := state.targetID
				if targetCertificateID == 0 {
					targetCertificateID = 1
				}
				host.CertificateID = &targetCertificateID
				host.ForceSSL = sourceHost.SSLForced
			}
		}
		if certificateWarning != "" {
			certificateWarning = fmt.Sprintf("proxy host #%d (%s): imported without SSL because it %s", sourceHost.ID, hostName, certificateWarning)
			candidate.Warnings = append(candidate.Warnings, certificateWarning)
		}

		unsupported := sourceHost.UnsupportedFeatures()
		if len(unsupported) > 0 {
			unsupportedWarning := fmt.Sprintf("proxy host #%d (%s): unsupported Nginx Proxy Manager features were not imported: %s", sourceHost.ID, hostName, strings.Join(unsupported, ", "))
			candidate.Warnings = append(candidate.Warnings, unsupportedWarning)
		}

		if err := proxyhost.Validate(&host); err != nil {
			if host.AdvancedConfig == "" {
				report.HostsSkipped++
				candidate.Reason = err.Error()
				report.Warnings = append(report.Warnings, fmt.Sprintf("proxy host #%d (%s): skipped: %v", sourceHost.ID, hostName, err))
				appendCandidate()
				continue
			}
			originalAdvancedConfig := host.AdvancedConfig
			host.AdvancedConfig = ""
			if retryErr := proxyhost.Validate(&host); retryErr != nil {
				report.HostsSkipped++
				candidate.Reason = retryErr.Error()
				report.Warnings = append(report.Warnings, fmt.Sprintf("proxy host #%d (%s): skipped: %v", sourceHost.ID, hostName, retryErr))
				appendCandidate()
				continue
			}
			advancedWarning := fmt.Sprintf("proxy host #%d (%s): advanced_config was skipped because it is not allowed: %v (original length %d)", sourceHost.ID, hostName, err, len(originalAdvancedConfig))
			candidate.Warnings = append(candidate.Warnings, advancedWarning)
		}
		for _, warning := range candidate.Warnings {
			report.Warnings = append(report.Warnings, warning)
		}

		candidate.Name = host.Name
		candidate.DomainNames = append([]string(nil), host.DomainNames...)
		candidate.ForwardScheme = host.ForwardScheme
		candidate.ForwardHost = host.ForwardHost
		candidate.ForwardPort = host.ForwardPort
		candidate.Enabled = host.Enabled
		candidate.WebSocketEnabled = host.WebSocketEnabled
		candidate.ForceSSL = host.ForceSSL
		candidate.CertificateAvailable = host.CertificateID != nil

		if options.DryRun {
			candidate.Importable = true
			report.HostsImported++
			report.Hosts = append(report.Hosts, candidate)
			for _, domain := range host.DomainNames {
				seenSourceDomains[strings.ToLower(domain)] = sourceHost.ID
			}
			continue
		}
		created, err := target.CreateProxyHost(ctx, host)
		if err != nil {
			report.HostsSkipped++
			candidate.Reason = fmt.Sprintf("create failed: %v", err)
			report.Warnings = append(report.Warnings, fmt.Sprintf("proxy host #%d (%s): create failed: %v", sourceHost.ID, hostName, err))
			appendCandidate()
			continue
		}
		candidate.Importable = true
		report.HostsImported++
		report.Hosts = append(report.Hosts, candidate)
		for _, domain := range created.DomainNames {
			existingDomains[strings.ToLower(domain)] = created.ID
		}
	}
	return report, nil
}

func openSourceDatabase(path string) (*sql.DB, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve source database path: %w", err)
	}
	info, err := os.Stat(absolute)
	if err != nil {
		return nil, fmt.Errorf("open source database: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("source database %s is not a regular file", absolute)
	}
	slashPath := filepath.ToSlash(absolute)
	if runtime.GOOS == "windows" && !strings.HasPrefix(slashPath, "/") {
		slashPath = "/" + slashPath
	}
	uri := url.URL{Scheme: "file", Path: slashPath}
	query := uri.Query()
	query.Set("mode", "ro")
	query.Add("_pragma", "query_only(1)")
	query.Add("_pragma", "busy_timeout(5000)")
	uri.RawQuery = query.Encode()

	database, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, fmt.Errorf("open source database: %w", err)
	}
	database.SetMaxOpenConns(1)
	if err := database.Ping(); err != nil {
		database.Close()
		return nil, fmt.Errorf("open source database: %w", err)
	}
	exists, err := tableExists(context.Background(), database, "proxy_host")
	if err != nil {
		database.Close()
		return nil, err
	}
	if !exists {
		database.Close()
		return nil, errors.New("source database is not an Nginx Proxy Manager database: proxy_host table not found")
	}
	return database, nil
}

func tableExists(ctx context.Context, database *sql.DB, name string) (bool, error) {
	var count int
	if err := database.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&count); err != nil {
		return false, fmt.Errorf("inspect source database schema: %w", err)
	}
	return count > 0, nil
}

// sourceTables is the allowlist for readSourceRows: table names are
// interpolated into SQL by design (identifiers cannot be bound as
// parameters), so only these literals may ever reach the query.
var sourceTables = map[string]bool{
	"certificate": true,
	"proxy_host":  true,
}

// maxSourceRows bounds how many rows any single source table may
// contribute; uploads are size-capped already, and this guards the
// in-memory row materialization against tiny rows in large databases.
const maxSourceRows = 100000

func readSourceRows(ctx context.Context, database *sql.DB, table string) ([]map[string]any, error) {
	if !sourceTables[table] {
		return nil, fmt.Errorf("internal error: table %q is not an allowlisted source table", table)
	}
	// LIMIT uses a constant literal; the table name is allowlisted above.
	rows, err := database.QueryContext(ctx, `SELECT * FROM `+table+` ORDER BY id LIMIT `+strconv.Itoa(maxSourceRows+1))
	if err != nil {
		return nil, fmt.Errorf("read source %s table: %w", table, err)
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return nil, fmt.Errorf("read source %s columns: %w", table, err)
	}
	result := make([]map[string]any, 0)
	for rows.Next() {
		values := make([]any, len(columns))
		destinations := make([]any, len(columns))
		for index := range values {
			destinations[index] = &values[index]
		}
		if err := rows.Scan(destinations...); err != nil {
			return nil, fmt.Errorf("scan source %s row: %w", table, err)
		}
		row := make(map[string]any, len(columns))
		for index, column := range columns {
			value := values[index]
			if bytes, ok := value.([]byte); ok {
				value = string(bytes)
			}
			row[column] = value
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate source %s rows: %w", table, err)
	}
	if len(result) > maxSourceRows {
		return nil, fmt.Errorf("source table %s exceeds %d rows; import is rejected", table, maxSourceRows)
	}
	return result, nil
}

func readSourceCertificates(ctx context.Context, database *sql.DB) ([]sourceCertificate, error) {
	exists, err := tableExists(ctx, database, "certificate")
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, nil
	}
	rows, err := readSourceRows(ctx, database, "certificate")
	if err != nil {
		return nil, err
	}
	certificates := make([]sourceCertificate, 0, len(rows))
	for _, row := range rows {
		if rowInt64(row, "is_deleted", 0) != 0 {
			continue
		}
		var meta certificateMeta
		if raw := rowString(row, "meta"); raw != "" {
			_ = json.Unmarshal([]byte(raw), &meta)
		}
		certificates = append(certificates, sourceCertificate{
			ID:          rowInt64(row, "id", 0),
			Provider:    strings.ToLower(strings.TrimSpace(rowString(row, "provider"))),
			NiceName:    strings.TrimSpace(rowString(row, "nice_name")),
			DomainNames: parseJSONStringSlice(row["domain_names"]),
			Meta:        meta,
		})
	}
	return certificates, nil
}

func readSourceProxyHosts(ctx context.Context, database *sql.DB) ([]sourceProxyHost, error) {
	rows, err := readSourceRows(ctx, database, "proxy_host")
	if err != nil {
		return nil, err
	}
	hosts := make([]sourceProxyHost, 0, len(rows))
	for _, row := range rows {
		if rowInt64(row, "is_deleted", 0) != 0 {
			continue
		}
		hosts = append(hosts, sourceProxyHost{
			ID:                  rowInt64(row, "id", 0),
			DomainNames:         parseJSONStringSlice(row["domain_names"]),
			ForwardScheme:       rowString(row, "forward_scheme"),
			ForwardHost:         rowString(row, "forward_host"),
			ForwardPort:         int(rowInt64(row, "forward_port", 0)),
			Enabled:             rowBool(row, "enabled", true),
			CertificateID:       rowInt64(row, "certificate_id", 0),
			SSLForced:           rowBool(row, "ssl_forced", false),
			AllowWebSocket:      rowBool(row, "allow_websocket_upgrade", false),
			AdvancedConfig:      rowString(row, "advanced_config"),
			AccessListID:        rowInt64(row, "access_list_id", 0),
			CachingEnabled:      rowBool(row, "caching_enabled", false),
			BlockExploits:       rowBool(row, "block_exploits", false),
			HSTSenabled:         rowBool(row, "hsts_enabled", false),
			HSTSSubdomains:      rowBool(row, "hsts_subdomains", false),
			HTTP2Support:        rowBool(row, "http2_support", false),
			TrustForwardedProto: rowBool(row, "trust_forwarded_proto", false),
			LocationCount:       countJSONArray(row["locations"]),
		})
	}
	return hosts, nil
}

func buildImportedCertificate(source sourceCertificate, fallbackEmail string, letsEncryptDomains []string, letsEncryptBundle *certificate.Bundle) (model.Certificate, *certificate.Bundle, error) {
	email := strings.ToLower(strings.TrimSpace(source.Meta.Email))
	if _, err := certificate.ValidateEmail(email); err != nil {
		email = fallbackEmail
	}
	if letsEncryptBundle != nil {
		if len(letsEncryptDomains) == 0 {
			letsEncryptDomains = source.DomainNames
		}
		domains, err := certificate.ValidateDomains(letsEncryptDomains)
		if err != nil {
			return model.Certificate{}, nil, fmt.Errorf("certificate domains: %w", err)
		}
		name := source.NiceName
		if name == "" {
			name = domains[0]
		}
		notBefore := letsEncryptBundle.NotBefore.UTC()
		notAfter := letsEncryptBundle.NotAfter.UTC()
		return model.Certificate{
			Name:      truncateName(name, 120),
			Domains:   domains,
			Email:     email,
			Provider:  certificate.ProviderLetsEncrypt,
			Status:    certificate.StatusPending,
			NotBefore: &notBefore,
			NotAfter:  &notAfter,
		}, letsEncryptBundle, nil
	}
	if strings.TrimSpace(source.Meta.Certificate) != "" || strings.TrimSpace(source.Meta.CertificateKey) != "" {
		certificatePEM := []byte(source.Meta.Certificate)
		if strings.TrimSpace(source.Meta.IntermediateCertificate) != "" {
			certificatePEM = append(append(certificatePEM, '\n'), []byte(source.Meta.IntermediateCertificate)...)
		}
		keyPEM := []byte(source.Meta.CertificateKey)
		domains, bundle, err := parseCertificateMaterials(certificatePEM, keyPEM, source.DomainNames)
		if err != nil {
			return model.Certificate{}, nil, err
		}
		name := source.NiceName
		if name == "" {
			name = domains[0]
		}
		notBefore := bundle.NotBefore.UTC()
		notAfter := bundle.NotAfter.UTC()
		return model.Certificate{
			Name:      truncateName(name, 120),
			Domains:   domains,
			Email:     email,
			Provider:  certificate.ProviderImported,
			Status:    certificate.StatusPending,
			NotBefore: &notBefore,
			NotAfter:  &notAfter,
		}, &bundle, nil
	}

	domains, err := certificate.ValidateDomains(source.DomainNames)
	if err != nil {
		return model.Certificate{}, nil, fmt.Errorf("invalid certificate domains: %w", err)
	}
	name := source.NiceName
	if name == "" {
		name = domains[0]
	}
	return model.Certificate{
		Name:      truncateName(name, 120),
		Domains:   domains,
		Email:     email,
		Provider:  certificate.ProviderCloudflare,
		Status:    certificate.StatusError,
		LastError: pendingCertificateMessage,
	}, nil, nil
}

func parseCertificateMaterials(certificatePEM, keyPEM []byte, fallbackDomains []string) ([]string, certificate.Bundle, error) {
	pair, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		return nil, certificate.Bundle{}, fmt.Errorf("invalid certificate/key data: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return nil, certificate.Bundle{}, errors.New("certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, certificate.Bundle{}, fmt.Errorf("parse certificate: %w", err)
	}
	candidateDomains := append([]string(nil), leaf.DNSNames...)
	if len(candidateDomains) == 0 && strings.TrimSpace(leaf.Subject.CommonName) != "" {
		candidateDomains = []string{leaf.Subject.CommonName}
	}
	if len(candidateDomains) == 0 {
		candidateDomains = fallbackDomains
	}
	domains, err := certificate.ValidateDomains(candidateDomains)
	if err != nil {
		return nil, certificate.Bundle{}, fmt.Errorf("certificate domains: %w", err)
	}
	notBefore := leaf.NotBefore.UTC()
	notAfter := leaf.NotAfter.UTC()
	return domains, certificate.Bundle{
		CertificatePEM: certificatePEM,
		PrivateKeyPEM:  keyPEM,
		NotBefore:      notBefore,
		NotAfter:       notAfter,
	}, nil
}

func resolveLetsEncryptLiveDir(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	absolute, err := filepath.Abs(value)
	if err != nil {
		return "", fmt.Errorf("resolve Let's Encrypt directory: %w", err)
	}
	info, err := os.Stat(absolute)
	if err != nil {
		return "", fmt.Errorf("Let's Encrypt directory is not accessible: %w", err)
	}
	if !info.IsDir() {
		return "", errors.New("Let's Encrypt path must be a directory")
	}
	if filepath.Base(absolute) == "live" {
		return absolute, nil
	}
	liveCandidate := filepath.Join(absolute, "live")
	if info, err := os.Stat(liveCandidate); err == nil && info.IsDir() {
		return liveCandidate, nil
	}
	return absolute, nil
}

func readLetsEncryptBundle(liveDir string, sourceID int64) ([]string, *certificate.Bundle, error) {
	directory := filepath.Join(liveDir, fmt.Sprintf("npm-%d", sourceID))
	certificatePath := filepath.Join(directory, "fullchain.pem")
	privateKeyPath := filepath.Join(directory, "privkey.pem")
	certificatePEM, err := os.ReadFile(certificatePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("read %s: %w", certificatePath, err)
	}
	keyPEM, err := os.ReadFile(privateKeyPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("read %s: %w", privateKeyPath, err)
	}
	domains, bundle, err := parseCertificateMaterials(certificatePEM, keyPEM, nil)
	if err != nil {
		return nil, nil, err
	}
	return domains, &bundle, nil
}

func storeReplacementBundle(ctx context.Context, target store.Store, dataDir string, certificateID int64, modelCertificate model.Certificate, bundle certificate.Bundle) error {
	certificatePath, privateKeyPath, err := certificate.WriteBundle(dataDir, certificateID, bundle)
	if err != nil {
		return err
	}
	modelCertificate.ID = certificateID
	modelCertificate.Status = certificate.StatusIssued
	modelCertificate.CertificatePath = certificatePath
	modelCertificate.PrivateKeyPath = privateKeyPath
	modelCertificate.LastError = ""
	if _, err := target.UpdateCertificate(ctx, modelCertificate); err != nil {
		_ = certificate.RemoveBundle(dataDir, certificateID)
		return err
	}
	return nil
}

func (host sourceProxyHost) DisplayName() string {
	domains := proxyhost.NormalizeDomains(strings.Join(host.DomainNames, "\n"))
	if len(domains) == 0 {
		return fmt.Sprintf("Imported host %d", host.ID)
	}
	return truncateName(strings.Join(domains, ", "), 120)
}

func (host sourceProxyHost) UnsupportedFeatures() []string {
	features := make([]string, 0)
	if host.AccessListID > 0 {
		features = append(features, "access list")
	}
	if host.LocationCount > 0 {
		features = append(features, fmt.Sprintf("%d custom location(s)", host.LocationCount))
	}
	if host.CachingEnabled {
		features = append(features, "proxy caching")
	}
	if host.BlockExploits {
		features = append(features, "exploit blocking")
	}
	if host.HSTSenabled || host.HSTSSubdomains {
		features = append(features, "HSTS")
	}
	if host.HTTP2Support {
		features = append(features, "HTTP/2 toggle")
	}
	if host.TrustForwardedProto {
		features = append(features, "trust forwarded proto")
	}
	return features
}

func certificateLookupKey(name string, domains []string) string {
	normalized := make([]string, 0, len(domains))
	for _, domain := range domains {
		normalized = append(normalized, strings.ToLower(strings.TrimSpace(domain)))
	}
	sort.Strings(normalized)
	return strings.ToLower(strings.TrimSpace(name)) + "\x00" + strings.Join(normalized, ",")
}

func truncateName(value string, maximum int) string {
	value = strings.TrimSpace(value)
	runes := []rune(value)
	if len(runes) > maximum {
		return string(runes[:maximum])
	}
	return value
}

func parseJSONStringSlice(value any) []string {
	text := strings.TrimSpace(valueString(value))
	if text == "" || text == "null" {
		return nil
	}
	var values []string
	if err := json.Unmarshal([]byte(text), &values); err == nil {
		return values
	}
	var decoded any
	if err := json.Unmarshal([]byte(text), &decoded); err == nil {
		if single, ok := decoded.(string); ok {
			if err := json.Unmarshal([]byte(single), &values); err == nil {
				return values
			}
			return []string{single}
		}
	}
	return nil
}

func countJSONArray(value any) int64 {
	text := strings.TrimSpace(valueString(value))
	if text == "" || text == "null" {
		return 0
	}
	var items []json.RawMessage
	if err := json.Unmarshal([]byte(text), &items); err != nil {
		return 0
	}
	return int64(len(items))
}

func valueString(value any) string {
	switch typed := value.(type) {
	case nil:
		return ""
	case string:
		return typed
	case []byte:
		return string(typed)
	default:
		return fmt.Sprintf("%v", typed)
	}
}

func rowString(row map[string]any, key string) string {
	return strings.TrimSpace(valueString(row[key]))
}

func rowInt64(row map[string]any, key string, fallback int64) int64 {
	value, exists := row[key]
	if !exists || value == nil {
		return fallback
	}
	switch typed := value.(type) {
	case int64:
		return typed
	case int:
		return int64(typed)
	case float64:
		return int64(typed)
	case bool:
		if typed {
			return 1
		}
		return 0
	case string:
		var parsed int64
		if _, err := fmt.Sscan(strings.TrimSpace(typed), &parsed); err == nil {
			return parsed
		}
	}
	return fallback
}

func rowBool(row map[string]any, key string, fallback bool) bool {
	value, exists := row[key]
	if !exists || value == nil {
		return fallback
	}
	return rowInt64(row, key, boolToInt64(fallback)) != 0
}

func boolToInt64(value bool) int64 {
	if value {
		return 1
	}
	return 0
}
