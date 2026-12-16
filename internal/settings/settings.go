// Package settings persists runtime-editable ACME and panel settings.
package settings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/brooqs/quietgateway/internal/certificate"
	"github.com/brooqs/quietgateway/internal/store"
)

const (
	// KeyACMEEmail is the default ACME contact email.
	KeyACMEEmail = "acme_email"
	// KeyACMEStaging selects the Let's Encrypt staging directory.
	KeyACMEStaging = "acme_staging"
	// KeyACMEDNSResolvers stores the JSON resolver list used for DNS-01 checks.
	KeyACMEDNSResolvers = "acme_dns_resolvers"

	// TokenSourceStored means the token was saved through the panel.
	TokenSourceStored = "stored"
	// TokenSourceEnvironment means the token came from environment configuration.
	TokenSourceEnvironment = "environment"
	// TokenSourceNone means no Cloudflare token is configured.
	TokenSourceNone = "none"

	secretFileName = "cloudflare-api-token"
)

// Defaults are the startup defaults derived from environment/CLI configuration.
type Defaults struct {
	ACMEEmail          string
	ACMEStaging        bool
	ACMEDNSResolvers   []string
	CloudflareAPIToken string
}

// Values are the non-secret settings exposed to the management API.
type Values struct {
	ACMEEmail                 string   `json:"acmeEmail"`
	ACMEStaging               bool     `json:"acmeStaging"`
	ACMEDNSResolvers          []string `json:"acmeDnsResolvers"`
	CloudflareTokenConfigured bool     `json:"cloudflareTokenConfigured"`
	CloudflareTokenSource     string   `json:"cloudflareTokenSource"`
}

// Loaded contains public settings plus the resolved Cloudflare token for runtime use.
type Loaded struct {
	Values
	CloudflareToken string `json:"-"`
}

// Update contains optional settings changes from the management API.
type Update struct {
	ACMEEmail            *string   `json:"acmeEmail"`
	ACMEStaging          *bool     `json:"acmeStaging"`
	ACMEDNSResolvers     *[]string `json:"acmeDnsResolvers"`
	CloudflareAPIToken   *string   `json:"cloudflareApiToken"`
	ClearCloudflareToken bool      `json:"clearCloudflareApiToken"`
}

// ValidationError identifies an invalid settings value.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	if e.Field == "" {
		return e.Message
	}
	return e.Field + ": " + e.Message
}

// IsValidationError reports whether err is a settings validation error.
func IsValidationError(err error) bool {
	var validationError *ValidationError
	return errors.As(err, &validationError)
}

// Load resolves persisted settings over startup defaults.
func Load(ctx context.Context, database store.Store, dataDir string, defaults Defaults) (Loaded, error) {
	email := strings.TrimSpace(defaults.ACMEEmail)
	if value, err := database.GetSetting(ctx, KeyACMEEmail); err == nil {
		email = strings.TrimSpace(value)
	} else if !errors.Is(err, store.ErrNotFound) {
		return Loaded{}, fmt.Errorf("load ACME email setting: %w", err)
	}
	if email != "" {
		if _, err := certificate.ValidateEmail(email); err != nil {
			return Loaded{}, fmt.Errorf("stored ACME email is invalid: %w", err)
		}
	}

	staging := defaults.ACMEStaging
	if value, err := database.GetSetting(ctx, KeyACMEStaging); err == nil {
		parsed, parseErr := strconv.ParseBool(value)
		if parseErr != nil {
			return Loaded{}, fmt.Errorf("stored ACME staging setting is invalid: %w", parseErr)
		}
		staging = parsed
	} else if !errors.Is(err, store.ErrNotFound) {
		return Loaded{}, fmt.Errorf("load ACME staging setting: %w", err)
	}

	resolvers := append([]string(nil), defaults.ACMEDNSResolvers...)
	if value, err := database.GetSetting(ctx, KeyACMEDNSResolvers); err == nil {
		var decoded []string
		if decodeErr := json.Unmarshal([]byte(value), &decoded); decodeErr != nil {
			return Loaded{}, fmt.Errorf("stored ACME DNS resolvers are invalid: %w", decodeErr)
		}
		resolvers = decoded
	} else if !errors.Is(err, store.ErrNotFound) {
		return Loaded{}, fmt.Errorf("load ACME DNS resolvers setting: %w", err)
	}
	normalizedResolvers, err := NormalizeResolvers(resolvers)
	if err != nil {
		return Loaded{}, fmt.Errorf("stored ACME DNS resolvers are invalid: %w", err)
	}

	storedToken, err := ReadSecretToken(dataDir)
	if err != nil {
		return Loaded{}, err
	}
	token := storedToken
	source := TokenSourceNone
	if storedToken != "" {
		source = TokenSourceStored
	} else {
		token = strings.TrimSpace(defaults.CloudflareAPIToken)
		if token != "" {
			source = TokenSourceEnvironment
		}
	}
	return Loaded{
		Values: Values{
			ACMEEmail:                 email,
			ACMEStaging:               staging,
			ACMEDNSResolvers:          normalizedResolvers,
			CloudflareTokenConfigured: token != "",
			CloudflareTokenSource:     source,
		},
		CloudflareToken: token,
	}, nil
}

// Apply validates and persists updates over the current settings.
func Apply(ctx context.Context, database store.Store, dataDir string, defaults Defaults, current Loaded, update Update) (Loaded, error) {
	email := current.ACMEEmail
	if update.ACMEEmail != nil {
		email = strings.TrimSpace(*update.ACMEEmail)
	}
	if email != "" {
		normalized, err := certificate.ValidateEmail(email)
		if err != nil {
			return Loaded{}, &ValidationError{Field: "acmeEmail", Message: err.Error()}
		}
		email = normalized
	}

	staging := current.ACMEStaging
	if update.ACMEStaging != nil {
		staging = *update.ACMEStaging
	}

	resolvers := append([]string(nil), current.ACMEDNSResolvers...)
	if update.ACMEDNSResolvers != nil {
		normalized, err := NormalizeResolvers(*update.ACMEDNSResolvers)
		if err != nil {
			return Loaded{}, &ValidationError{Field: "acmeDnsResolvers", Message: err.Error()}
		}
		resolvers = normalized
	}

	token := current.CloudflareToken
	source := current.CloudflareTokenSource
	newTokenInput := ""
	if update.CloudflareAPIToken != nil {
		newTokenInput = strings.TrimSpace(*update.CloudflareAPIToken)
	}
	if update.ClearCloudflareToken && newTokenInput != "" {
		return Loaded{}, &ValidationError{Field: "cloudflareApiToken", Message: "cannot set and clear the Cloudflare token at the same time"}
	}

	oldStoredToken, err := ReadSecretToken(dataDir)
	if err != nil {
		return Loaded{}, err
	}
	tokenFileChanged := false
	if update.ClearCloudflareToken {
		if err := RemoveSecretToken(dataDir); err != nil {
			return Loaded{}, err
		}
		tokenFileChanged = true
		token = strings.TrimSpace(defaults.CloudflareAPIToken)
		if token == "" {
			source = TokenSourceNone
		} else {
			source = TokenSourceEnvironment
		}
	} else if newTokenInput != "" {
		if err := validateToken(newTokenInput); err != nil {
			return Loaded{}, &ValidationError{Field: "cloudflareApiToken", Message: err.Error()}
		}
		if err := WriteSecretToken(dataDir, newTokenInput); err != nil {
			return Loaded{}, err
		}
		tokenFileChanged = true
		token = newTokenInput
		source = TokenSourceStored
	}
	if token != "" && source == TokenSourceNone {
		source = TokenSourceStored
	}
	if token == "" {
		source = TokenSourceNone
	}

	encodedResolvers, err := json.Marshal(resolvers)
	if err != nil {
		return Loaded{}, fmt.Errorf("encode ACME DNS resolvers: %w", err)
	}
	storedValues := map[string]string{
		KeyACMEEmail:        email,
		KeyACMEStaging:      strconv.FormatBool(staging),
		KeyACMEDNSResolvers: string(encodedResolvers),
	}
	for key, value := range storedValues {
		if err := database.SetSetting(ctx, key, value); err != nil {
			if tokenFileChanged {
				if oldStoredToken == "" {
					_ = RemoveSecretToken(dataDir)
				} else {
					_ = WriteSecretToken(dataDir, oldStoredToken)
				}
			}
			return Loaded{}, err
		}
	}

	return Loaded{
		Values: Values{
			ACMEEmail:                 email,
			ACMEStaging:               staging,
			ACMEDNSResolvers:          resolvers,
			CloudflareTokenConfigured: token != "",
			CloudflareTokenSource:     source,
		},
		CloudflareToken: token,
	}, nil
}

// NormalizeResolvers validates and deduplicates ACME DNS resolver addresses.
func NormalizeResolvers(values []string) ([]string, error) {
	result := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		if _, err := netip.ParseAddr(value); err != nil {
			if addrPort, portErr := netip.ParseAddrPort(value); portErr != nil || addrPort.Port() == 0 {
				return nil, fmt.Errorf("invalid DNS resolver %q: expected an IP address or IP:port", raw)
			}
		}
		if seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	if len(result) == 0 {
		return nil, errors.New("at least one ACME DNS resolver is required")
	}
	return result, nil
}

func validateToken(token string) error {
	if len(token) > 4096 {
		return errors.New("Cloudflare API token must be at most 4096 characters")
	}
	for _, character := range token {
		if unicode.IsSpace(character) || unicode.IsControl(character) {
			return errors.New("Cloudflare API token contains invalid characters")
		}
	}
	return nil
}

// ReadSecretToken reads the stored Cloudflare API token if present.
func ReadSecretToken(dataDir string) (string, error) {
	if strings.TrimSpace(dataDir) == "" {
		return "", nil
	}
	path := filepath.Join(dataDir, "secrets", secretFileName)
	content, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("read Cloudflare API token: %w", err)
	}
	return strings.TrimSpace(string(content)), nil
}

// WriteSecretToken atomically stores the Cloudflare API token with 0600 permissions.
func WriteSecretToken(dataDir, token string) error {
	if strings.TrimSpace(dataDir) == "" {
		return errors.New("secret storage directory is not configured")
	}
	directory, err := filepath.Abs(filepath.Join(dataDir, "secrets"))
	if err != nil {
		return fmt.Errorf("resolve secrets directory: %w", err)
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create secrets directory: %w", err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return fmt.Errorf("restrict secrets directory permissions: %w", err)
	}
	path := filepath.Join(directory, secretFileName)
	temporary, err := os.CreateTemp(directory, ".quietgateway-secret-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary secret file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return fmt.Errorf("set secret file permissions: %w", err)
	}
	if _, err := temporary.WriteString(token + "\n"); err != nil {
		temporary.Close()
		return fmt.Errorf("write secret file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return fmt.Errorf("sync secret file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close secret file: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("replace secret file: %w", err)
	}
	return nil
}

// RemoveSecretToken deletes the stored Cloudflare API token.
func RemoveSecretToken(dataDir string) error {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	path := filepath.Join(dataDir, "secrets", secretFileName)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove stored Cloudflare API token: %w", err)
	}
	return nil
}
