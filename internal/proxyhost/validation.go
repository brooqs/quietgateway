package proxyhost

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"

	"github.com/brooqs/npm-go/internal/model"
)

var (
	domainPattern = regexp.MustCompile(`^(?:\*\.)?(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	hostPattern   = regexp.MustCompile(`^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
)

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
		if len(domain) > 253 {
			return &ValidationError{Field: "domainNames", Message: fmt.Sprintf("domain %q is too long", domain)}
		}
		if !domainPattern.MatchString(domain) {
			return &ValidationError{Field: "domainNames", Message: fmt.Sprintf("domain %q is invalid", domain)}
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

	return nil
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
