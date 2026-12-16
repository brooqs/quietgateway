package proxyhost

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"

	"github.com/brooqs/quietgateway/internal/model"
)

var (
	domainPattern     = regexp.MustCompile(`^(?:\*\.)?(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	hostPattern       = regexp.MustCompile(`^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	headerNamePattern = regexp.MustCompile("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$")
)

var allowedAdvancedDirectives = map[string]struct{}{
	"add_header": {}, "client_body_buffer_size": {}, "client_body_timeout": {},
	"client_header_timeout": {}, "client_max_body_size": {}, "etag": {},
	"expires": {}, "gzip": {}, "gzip_disable": {}, "gzip_min_length": {},
	"gzip_proxied": {}, "gzip_types": {}, "gzip_vary": {}, "keepalive_timeout": {},
	"limit_conn": {}, "limit_req": {}, "proxy_buffer_size": {}, "proxy_buffering": {},
	"proxy_buffers": {}, "proxy_busy_buffers_size": {}, "proxy_cache": {},
	"proxy_cache_background_update": {}, "proxy_cache_bypass": {},
	"proxy_cache_key": {}, "proxy_cache_lock": {}, "proxy_cache_methods": {},
	"proxy_cache_min_uses": {}, "proxy_cache_revalidate": {},
	"proxy_cache_use_stale": {}, "proxy_cache_valid": {}, "proxy_connect_timeout": {},
	"proxy_hide_header": {}, "proxy_ignore_headers": {}, "proxy_intercept_errors": {},
	"proxy_next_upstream": {}, "proxy_next_upstream_tries": {},
	"proxy_next_upstream_timeout": {}, "proxy_pass_header": {},
	"proxy_read_timeout": {}, "proxy_request_buffering": {}, "proxy_send_timeout": {},
	"send_timeout": {},
}

var reservedProxyHeaderNames = map[string]struct{}{
	"connection": {}, "content-length": {}, "host": {}, "keep-alive": {},
	"proxy-authenticate": {}, "proxy-authorization": {}, "proxy-connection": {},
	"te": {}, "trailer": {},
	"transfer-encoding": {}, "upgrade": {}, "x-forwarded-for": {},
	"x-forwarded-proto": {}, "x-real-ip": {},
}

// ValidationError identifies an invalid proxy host field.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	if e.Field == "" {
		return e.Message
	}
	return fmt.Sprintf("%s: %s", e.Field, e.Message)
}

// NormalizeDomains converts comma or newline separated domain input into a
// normalized, de-duplicated domain list.
func NormalizeDomains(value string) []string {
	parts := strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r'
	})
	seen := make(map[string]struct{}, len(parts))
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		domain := strings.ToLower(strings.TrimSpace(part))
		if domain == "" {
			continue
		}
		if _, exists := seen[domain]; exists {
			continue
		}
		seen[domain] = struct{}{}
		result = append(result, domain)
	}
	return result
}

// ValidateDomain validates a single normalized or wildcard domain name.
func ValidateDomain(domain string) error {
	if len(domain) > 253 {
		return fmt.Errorf("domain %q is too long", domain)
	}
	if !domainPattern.MatchString(domain) {
		return fmt.Errorf("domain %q is invalid", domain)
	}
	return nil
}

// Validate normalizes and validates a proxy host.
func Validate(host *model.ProxyHost) error {
	host.Name = strings.TrimSpace(host.Name)
	host.ForwardScheme = strings.ToLower(strings.TrimSpace(host.ForwardScheme))
	host.ForwardHost = strings.ToLower(strings.TrimSpace(host.ForwardHost))

	if host.Name == "" {
		return &ValidationError{Field: "name", Message: "proxy host name is required"}
	}
	if len(host.Name) > 120 {
		return &ValidationError{Field: "name", Message: "proxy host name must be at most 120 characters"}
	}

	host.DomainNames = uniqueDomains(host.DomainNames)
	if len(host.DomainNames) == 0 {
		return &ValidationError{Field: "domainNames", Message: "at least one domain name is required"}
	}
	if len(host.DomainNames) > 100 {
		return &ValidationError{Field: "domainNames", Message: "at most 100 domain names are allowed"}
	}
	for _, domain := range host.DomainNames {
		if err := ValidateDomain(domain); err != nil {
			return &ValidationError{Field: "domainNames", Message: err.Error()}
		}
	}

	if host.ForwardScheme != "http" && host.ForwardScheme != "https" {
		return &ValidationError{Field: "forwardScheme", Message: "forward scheme must be http or https"}
	}
	if host.ForwardHost == "" {
		return &ValidationError{Field: "forwardHost", Message: "forward host is required"}
	}
	if net.ParseIP(host.ForwardHost) == nil && !hostPattern.MatchString(host.ForwardHost) {
		return &ValidationError{Field: "forwardHost", Message: "forward host must be a valid hostname or IP address"}
	}
	if host.ForwardPort < 1 || host.ForwardPort > 65535 {
		return &ValidationError{Field: "forwardPort", Message: "forward port must be between 1 and 65535"}
	}
	if host.CertificateID != nil && *host.CertificateID <= 0 {
		host.CertificateID = nil
	}
	if host.ForceSSL && host.CertificateID == nil {
		return &ValidationError{Field: "forceSSL", Message: "force SSL requires an assigned certificate"}
	}
	if host.CertificateID == nil {
		host.ForceSSL = false
		host.SSLCertificatePath = ""
		host.SSLPrivateKeyPath = ""
	}
	if host.AccessListID != nil && *host.AccessListID <= 0 {
		host.AccessListID = nil
	}
	if host.AccessListID == nil {
		host.AccessList = nil
	}

	advancedConfig, err := normalizeAdvancedConfig(host.AdvancedConfig)
	if err != nil {
		return err
	}
	host.AdvancedConfig = advancedConfig

	headers, err := normalizeCustomHeaders(host.CustomHeaders)
	if err != nil {
		return err
	}
	host.CustomHeaders = headers

	return nil
}

func normalizeAdvancedConfig(value string) (string, error) {
	value = strings.ReplaceAll(value, "\r\n", "\n")
	value = strings.ReplaceAll(value, "\r", "\n")
	if len(value) > 16*1024 {
		return "", &ValidationError{Field: "advancedConfig", Message: "advanced configuration must be at most 16 KiB"}
	}
	if strings.ContainsRune(value, '\x00') {
		return "", &ValidationError{Field: "advancedConfig", Message: "advanced configuration contains an invalid control character"}
	}

	lines := make([]string, 0)
	for index, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.ContainsAny(line, "{}") {
			return "", &ValidationError{Field: "advancedConfig", Message: fmt.Sprintf("advanced configuration line %d cannot contain braces", index+1)}
		}
		if !strings.HasSuffix(line, ";") || strings.Count(line, ";") != 1 {
			return "", &ValidationError{Field: "advancedConfig", Message: fmt.Sprintf("advanced configuration line %d must be a single directive ending with a semicolon", index+1)}
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if _, allowed := allowedAdvancedDirectives[fields[0]]; !allowed {
			return "", &ValidationError{Field: "advancedConfig", Message: fmt.Sprintf("advanced configuration directive %q is not allowed", fields[0])}
		}
		for _, character := range line {
			if character < 0x20 && character != '\t' {
				return "", &ValidationError{Field: "advancedConfig", Message: fmt.Sprintf("advanced configuration line %d contains an invalid control character", index+1)}
			}
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n"), nil
}

func normalizeCustomHeaders(headers []model.ProxyHeader) ([]model.ProxyHeader, error) {
	if len(headers) > 50 {
		return nil, &ValidationError{Field: "customHeaders", Message: "at most 50 custom headers are allowed"}
	}
	seen := make(map[string]struct{}, len(headers))
	result := make([]model.ProxyHeader, 0, len(headers))
	for _, header := range headers {
		header.Name = strings.TrimSpace(header.Name)
		header.Value = strings.TrimSpace(header.Value)
		if header.Name == "" && header.Value == "" {
			continue
		}
		if header.Name == "" {
			return nil, &ValidationError{Field: "customHeaders", Message: "custom header name is required"}
		}
		if len(header.Name) > 128 || !headerNamePattern.MatchString(header.Name) {
			return nil, &ValidationError{Field: "customHeaders", Message: fmt.Sprintf("custom header name %q is invalid", header.Name)}
		}
		key := strings.ToLower(header.Name)
		if _, reserved := reservedProxyHeaderNames[key]; reserved {
			return nil, &ValidationError{Field: "customHeaders", Message: fmt.Sprintf("custom header name %q is reserved", header.Name)}
		}
		if len(header.Value) > 2048 {
			return nil, &ValidationError{Field: "customHeaders", Message: fmt.Sprintf("custom header %q value must be at most 2048 characters", header.Name)}
		}
		for index := 0; index < len(header.Value); index++ {
			if header.Value[index] < 0x20 || header.Value[index] > 0x7e {
				return nil, &ValidationError{Field: "customHeaders", Message: fmt.Sprintf("custom header %q value contains invalid characters", header.Name)}
			}
		}
		if _, exists := seen[key]; exists {
			return nil, &ValidationError{Field: "customHeaders", Message: fmt.Sprintf("custom header %q is duplicated", header.Name)}
		}
		seen[key] = struct{}{}
		result = append(result, header)
	}
	return result, nil
}

// IsValidationError reports whether err represents invalid user input.
func IsValidationError(err error) bool {
	var validationError *ValidationError
	return errors.As(err, &validationError)
}

func uniqueDomains(domains []string) []string {
	seen := make(map[string]struct{}, len(domains))
	result := make([]string, 0, len(domains))
	for _, domain := range domains {
		domain = strings.ToLower(strings.TrimSpace(domain))
		if domain == "" {
			continue
		}
		if _, exists := seen[domain]; exists {
			continue
		}
		seen[domain] = struct{}{}
		result = append(result, domain)
	}
	return result
}
