package config

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Config contains all runtime configuration for npm-go.
type Config struct {
	ListenAddr     string
	DataDir        string
	AdminEmail     string
	AdminPassword  string
	NginxBinary    string
	NginxConfig    string
	NginxInclude   string
	ManageNginx    bool
	SessionTTL     time.Duration
	SecureCookie   bool
	TrustedProxies []string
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

	cfg := Config{
		ListenAddr:     envString("NPM_GO_LISTEN", ":8090"),
		DataDir:        envString("NPM_GO_DATA_DIR", defaultDataDir),
		AdminEmail:     envString("NPM_GO_ADMIN_EMAIL", "admin@example.com"),
		AdminPassword:  os.Getenv("NPM_GO_ADMIN_PASSWORD"),
		NginxBinary:    envString("NPM_GO_NGINX_BINARY", "nginx"),
		NginxConfig:    envString("NPM_GO_NGINX_CONFIG", "/etc/nginx/nginx.conf"),
		NginxInclude:   envString("NPM_GO_NGINX_INCLUDE_DIR", "/etc/nginx/conf.d"),
		ManageNginx:    envBool("NPM_GO_MANAGE_NGINX", true),
		SessionTTL:     envDuration("NPM_GO_SESSION_TTL", 24*time.Hour),
		SecureCookie:   envBool("NPM_GO_SECURE_COOKIE", false),
		TrustedProxies: splitCSV(os.Getenv("NPM_GO_TRUSTED_PROXIES")),
	}

	fs := flag.NewFlagSet("npm-go", flag.ContinueOnError)
	fs.StringVar(&cfg.ListenAddr, "listen", cfg.ListenAddr, "HTTP listen address")
	fs.StringVar(&cfg.DataDir, "data-dir", cfg.DataDir, "persistent data directory")
	fs.StringVar(&cfg.AdminEmail, "admin-email", cfg.AdminEmail, "initial administrator email")
	fs.StringVar(&cfg.AdminPassword, "admin-password", cfg.AdminPassword, "initial administrator password")
	fs.StringVar(&cfg.NginxBinary, "nginx-binary", cfg.NginxBinary, "path to the nginx executable")
	fs.StringVar(&cfg.NginxConfig, "nginx-config", cfg.NginxConfig, "path to the main nginx configuration")
	fs.StringVar(&cfg.NginxInclude, "nginx-include-dir", cfg.NginxInclude, "directory where generated configuration is written")
	fs.BoolVar(&cfg.ManageNginx, "manage-nginx", cfg.ManageNginx, "generate and reload nginx configuration")
	fs.DurationVar(&cfg.SessionTTL, "session-ttl", cfg.SessionTTL, "session lifetime")
	fs.BoolVar(&cfg.SecureCookie, "secure-cookie", cfg.SecureCookie, "set Secure on session cookies")
	trustedProxies := joinCSV(cfg.TrustedProxies)
	fs.StringVar(&trustedProxies, "trusted-proxies", trustedProxies, "comma-separated trusted proxy addresses")

	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	if fs.NArg() != 0 {
		return Config{}, fmt.Errorf("unexpected argument: %s", fs.Arg(0))
	}
	cfg.TrustedProxies = splitCSV(trustedProxies)

	cfg.AdminEmail = normalizeEmail(cfg.AdminEmail)
	if cfg.AdminEmail == "" {
		return Config{}, errors.New("administrator email cannot be empty")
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

	return cfg, nil
}

func defaultDataDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("determine user config directory: %w", err)
	}
	return filepath.Join(base, "npm-go"), nil
}

func envString(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func envBool(name string, fallback bool) bool {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func envDuration(name string, fallback time.Duration) time.Duration {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return fallback
	}
	return parsed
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
