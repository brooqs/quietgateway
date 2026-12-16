package config

import (
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Config contains all runtime configuration for quietgateway.
type Config struct {
	ListenAddr         string
	DataDir            string
	AdminEmail         string
	AdminPassword      string
	NginxBinary        string
	NginxConfig        string
	NginxInclude       string
	NginxCABundle      string
	ManageNginx        bool
	VerifyUpstreamTLS  bool
	SessionTTL         time.Duration
	SecureCookie       bool
	TrustedProxies     []string
	CloudflareAPIToken string
	ACMEStaging        bool
	ACMEDNSResolvers   []string
}

// Load parses command-line flags and environment variables. Command-line
// flags take precedence over environment variables.
func Load(args []string) (Config, error) {
	if len(args) > 0 && args[0] == "serve" {
		args = args[1:]
	}

	defaultDataDir, err := defaultDataDir()
	if err != nil {
		return Config{}, err
	}
	manageNginx, err := envBool("QUIETGATEWAY_MANAGE_NGINX", true)
	if err != nil {
		return Config{}, err
	}
	secureCookie, err := envBool("QUIETGATEWAY_SECURE_COOKIE", false)
	if err != nil {
		return Config{}, err
	}
	caBundleFromEnvironment := os.Getenv("QUIETGATEWAY_NGINX_CA_BUNDLE") != ""
	verifyUpstreamTLS, err := envBool("QUIETGATEWAY_NGINX_VERIFY_UPSTREAM_TLS", true)
	if err != nil {
		return Config{}, err
	}
	sessionTTL, err := envDuration("QUIETGATEWAY_SESSION_TTL", 24*time.Hour)
	if err != nil {
		return Config{}, err
	}
	acmeStaging, err := envBool("QUIETGATEWAY_ACME_STAGING", false)
	if err != nil {
		return Config{}, err
	}

	cfg := Config{
		ListenAddr:         envString("QUIETGATEWAY_LISTEN", "127.0.0.1:8090"),
		DataDir:            envString("QUIETGATEWAY_DATA_DIR", defaultDataDir),
		AdminEmail:         envString("QUIETGATEWAY_ADMIN_EMAIL", "admin@example.com"),
		AdminPassword:      os.Getenv("QUIETGATEWAY_ADMIN_PASSWORD"),
		NginxBinary:        envString("QUIETGATEWAY_NGINX_BINARY", defaultNginxBinary()),
		NginxConfig:        envString("QUIETGATEWAY_NGINX_CONFIG", defaultNginxConfig()),
		NginxInclude:       envString("QUIETGATEWAY_NGINX_INCLUDE_DIR", defaultNginxIncludeDir()),
		NginxCABundle:      envString("QUIETGATEWAY_NGINX_CA_BUNDLE", defaultCABundle()),
		ManageNginx:        manageNginx,
		VerifyUpstreamTLS:  verifyUpstreamTLS,
		SessionTTL:         sessionTTL,
		SecureCookie:       secureCookie,
		TrustedProxies:     splitCSV(os.Getenv("QUIETGATEWAY_TRUSTED_PROXIES")),
		CloudflareAPIToken: stringsTrimSpace(os.Getenv("QUIETGATEWAY_CLOUDFLARE_API_TOKEN")),
		ACMEStaging:        acmeStaging,
		ACMEDNSResolvers:   splitCSV(envString("QUIETGATEWAY_ACME_DNS_RESOLVERS", "1.1.1.1:53,8.8.8.8:53")),
	}

	fs := flag.NewFlagSet("quietgateway", flag.ContinueOnError)
	fs.StringVar(&cfg.ListenAddr, "listen", cfg.ListenAddr, "HTTP listen address")
	fs.StringVar(&cfg.DataDir, "data-dir", cfg.DataDir, "persistent data directory")
	fs.StringVar(&cfg.AdminEmail, "admin-email", cfg.AdminEmail, "initial administrator email")
	fs.StringVar(&cfg.AdminPassword, "admin-password", cfg.AdminPassword, "initial administrator password")
	fs.StringVar(&cfg.NginxBinary, "nginx-binary", cfg.NginxBinary, "path to the nginx executable")
	fs.StringVar(&cfg.NginxConfig, "nginx-config", cfg.NginxConfig, "path to the main nginx configuration")
	fs.StringVar(&cfg.NginxInclude, "nginx-include-dir", cfg.NginxInclude, "directory where generated configuration is written")
	fs.StringVar(&cfg.NginxCABundle, "nginx-ca-bundle", cfg.NginxCABundle, "CA bundle used to verify HTTPS upstreams")
	fs.BoolVar(&cfg.ManageNginx, "manage-nginx", cfg.ManageNginx, "generate and reload nginx configuration")
	fs.BoolVar(&cfg.VerifyUpstreamTLS, "nginx-verify-upstream-tls", cfg.VerifyUpstreamTLS, "verify HTTPS upstream certificates")
	fs.DurationVar(&cfg.SessionTTL, "session-ttl", cfg.SessionTTL, "session lifetime")
	fs.BoolVar(&cfg.SecureCookie, "secure-cookie", cfg.SecureCookie, "set Secure on session cookies")
	fs.BoolVar(&cfg.ACMEStaging, "acme-staging", cfg.ACMEStaging, "use the Let's Encrypt staging directory")
	acmeDNSResolvers := joinCSV(cfg.ACMEDNSResolvers)
	fs.StringVar(&acmeDNSResolvers, "acme-dns-resolvers", acmeDNSResolvers, "comma-separated DNS resolvers used for ACME DNS-01 validation")
	trustedProxies := joinCSV(cfg.TrustedProxies)
	fs.StringVar(&trustedProxies, "trusted-proxies", trustedProxies, "comma-separated trusted proxy addresses")

	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	caBundleExplicit := caBundleFromEnvironment
	fs.Visit(func(item *flag.Flag) {
		if item.Name == "nginx-ca-bundle" {
			caBundleExplicit = true
		}
	})
	if fs.NArg() != 0 {
		return Config{}, fmt.Errorf("unexpected argument: %s", fs.Arg(0))
	}
	cfg.TrustedProxies = splitCSV(trustedProxies)
	if err := validateTrustedProxies(cfg.TrustedProxies); err != nil {
		return Config{}, err
	}
	cfg.ACMEDNSResolvers = splitCSV(acmeDNSResolvers)
	if err := validateDNSResolvers(cfg.ACMEDNSResolvers); err != nil {
		return Config{}, err
	}

	cfg.AdminEmail = normalizeEmail(cfg.AdminEmail)
	if cfg.AdminEmail == "" {
		return Config{}, errors.New("administrator email cannot be empty")
	}
	emailParts := strings.SplitN(cfg.AdminEmail, "@", 2)
	if len(cfg.AdminEmail) > 254 || strings.Count(cfg.AdminEmail, "@") != 1 || len(emailParts) != 2 || emailParts[0] == "" || emailParts[1] == "" || strings.ContainsAny(cfg.AdminEmail, " \t\r\n\x00") {
		return Config{}, errors.New("administrator email must be a valid email address")
	}
	if cfg.DataDir == "" {
		return Config{}, errors.New("data directory cannot be empty")
	}
	if cfg.ListenAddr == "" {
		return Config{}, errors.New("listen address cannot be empty")
	}
	if cfg.SessionTTL <= 0 {
		return Config{}, errors.New("session TTL must be greater than zero")
	}
	if cfg.ManageNginx && (cfg.NginxBinary == "" || cfg.NginxConfig == "" || cfg.NginxInclude == "") {
		return Config{}, errors.New("nginx binary, config and include directory are required when nginx management is enabled")
	}
	if cfg.ManageNginx && cfg.VerifyUpstreamTLS && stringsTrimSpace(cfg.NginxCABundle) == "" {
		return Config{}, errors.New("nginx CA bundle is required when upstream TLS verification is enabled; configure QUIETGATEWAY_NGINX_CA_BUNDLE or --nginx-ca-bundle, or explicitly disable verification")
	}
	if cfg.ManageNginx && caBundleExplicit && cfg.NginxCABundle != "" {
		info, err := os.Stat(cfg.NginxCABundle)
		if err != nil {
			return Config{}, fmt.Errorf("nginx CA bundle is not accessible: %w", err)
		}
		if !info.Mode().IsRegular() {
			return Config{}, errors.New("nginx CA bundle must be a regular file")
		}
	}
	return cfg, nil
}

// DefaultDataDir returns the operating system's default quietgateway data directory.
func DefaultDataDir() (string, error) {
	return defaultDataDir()
}

func defaultDataDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("determine user config directory: %w", err)
	}
	return filepath.Join(base, "quietgateway"), nil
}

func defaultNginxBinary() string {
	return "nginx"
}

func defaultNginxConfig() string {
	return defaultNginxConfigFor(runtime.GOOS)
}

func defaultNginxConfigFor(goos string) string {
	if goos == "windows" {
		return `C:\nginx\conf\nginx.conf`
	}
	return "/etc/nginx/nginx.conf"
}

func defaultNginxIncludeDir() string {
	return defaultNginxIncludeDirFor(runtime.GOOS)
}

func defaultNginxIncludeDirFor(goos string) string {
	if goos == "windows" {
		return `C:\nginx\conf\conf.d`
	}
	return "/etc/nginx/conf.d"
}

func defaultCABundle() string {
	return defaultCABundleFor(runtime.GOOS)
}

func defaultCABundleFor(goos string) string {
	switch goos {
	case "darwin":
		return "/etc/ssl/cert.pem"
	case "windows":
		// Nginx on Windows has no reliable platform trust-store path. Require
		// an explicit PEM bundle or explicit verification disablement.
		return ""
	default:
		return "/etc/ssl/certs/ca-certificates.crt"
	}
}

func envString(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func envBool(name string, fallback bool) (bool, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return false, fmt.Errorf("invalid boolean value for %s: %w", name, err)
	}
	return parsed, nil
}

func envDuration(name string, fallback time.Duration) (time.Duration, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("invalid duration value for %s: %w", name, err)
	}
	return parsed, nil
}

func normalizeEmail(value string) string {
	return lower(stringsTrimSpace(value))
}

func stringsTrimSpace(value string) string {
	// Kept local to avoid making the small parser depend on a package-wide
	// mutable helper.
	start, end := 0, len(value)
	for start < end && isSpace(value[start]) {
		start++
	}
	for end > start && isSpace(value[end-1]) {
		end--
	}
	return value[start:end]
}

func isSpace(value byte) bool {
	return value == ' ' || value == '\t' || value == '\n' || value == '\r'
}

func lower(value string) string {
	result := []byte(value)
	for i, char := range result {
		if char >= 'A' && char <= 'Z' {
			result[i] = char + ('a' - 'A')
		}
	}
	return string(result)
}

func validateDNSResolvers(values []string) error {
	if len(values) == 0 {
		return errors.New("at least one ACME DNS resolver is required")
	}
	for _, value := range values {
		if _, err := netip.ParseAddr(value); err == nil {
			continue
		}
		if addrPort, err := netip.ParseAddrPort(value); err == nil && addrPort.Port() != 0 {
			continue
		}
		return fmt.Errorf("invalid ACME DNS resolver %q: expected an IP address or IP:port", value)
	}
	return nil
}

func validateTrustedProxies(values []string) error {
	for _, value := range values {
		if _, err := netip.ParsePrefix(value); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(value); err != nil {
			return fmt.Errorf("invalid trusted proxy %q: expected an IP address or CIDR", value)
		}
	}
	return nil
}

func splitCSV(value string) []string {
	if value == "" {
		return nil
	}
	parts := splitAndTrim(value)
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if part != "" {
			result = append(result, part)
		}
	}
	return result
}

func splitAndTrim(value string) []string {
	var result []string
	start := 0
	for index := 0; index <= len(value); index++ {
		if index == len(value) || value[index] == ',' {
			result = append(result, stringsTrimSpace(value[start:index]))
			start = index + 1
		}
	}
	return result
}

func joinCSV(values []string) string {
	result := ""
	for index, value := range values {
		if index > 0 {
			result += ","
		}
		result += value
	}
	return result
}
