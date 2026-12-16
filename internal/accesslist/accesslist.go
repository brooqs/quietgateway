// Package accesslist validates access list rules and manages Nginx basic auth files.
package accesslist

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/brooqs/quietgateway/internal/model"
	"golang.org/x/crypto/bcrypt"
)

const (
	// MinPasswordLength is the minimum basic-auth password length.
	MinPasswordLength = 8
	// MaxPasswordLength is the maximum basic-auth password length.
	MaxPasswordLength = 128
	// MaxClients is the maximum number of IP rules per access list.
	MaxClients = 200
	// MaxUsers is the maximum number of basic-auth users per access list.
	MaxUsers = 100
)

var usernamePattern = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)

// ValidationError identifies an invalid access list field.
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

// Validate normalizes and validates an access list.
func Validate(list *model.AccessList) error {
	list.Name = strings.TrimSpace(list.Name)
	if list.Name == "" {
		return &ValidationError{Field: "name", Message: "access list name is required"}
	}
	if utf8.RuneCountInString(list.Name) > 120 {
		return &ValidationError{Field: "name", Message: "access list name must be at most 120 characters"}
	}
	if len(list.Clients) > MaxClients {
		return &ValidationError{Field: "clients", Message: fmt.Sprintf("at most %d client rules are allowed", MaxClients)}
	}
	seenClients := make(map[string]bool, len(list.Clients))
	normalizedClients := make([]model.AccessListClient, 0, len(list.Clients))
	for index, client := range list.Clients {
		client.Directive = strings.ToLower(strings.TrimSpace(client.Directive))
		client.Address = strings.TrimSpace(client.Address)
		if client.Directive != "allow" && client.Directive != "deny" {
			return &ValidationError{Field: "clients", Message: fmt.Sprintf("client rule %d directive must be allow or deny", index+1)}
		}
		if client.Address == "" {
			return &ValidationError{Field: "clients", Message: fmt.Sprintf("client rule %d address is required", index+1)}
		}
		if strings.EqualFold(client.Address, "all") {
			client.Address = "all"
		} else {
			normalized, err := normalizeNetwork(client.Address)
			if err != nil {
				return &ValidationError{Field: "clients", Message: fmt.Sprintf("client rule %d address is invalid: %v", index+1, err)}
			}
			client.Address = normalized
		}
		key := client.Directive + " " + client.Address
		if seenClients[key] {
			return &ValidationError{Field: "clients", Message: fmt.Sprintf("duplicate client rule %q", key)}
		}
		seenClients[key] = true
		normalizedClients = append(normalizedClients, client)
	}
	list.Clients = normalizedClients

	if len(list.Users) > MaxUsers {
		return &ValidationError{Field: "users", Message: fmt.Sprintf("at most %d authentication users are allowed", MaxUsers)}
	}
	seenUsers := make(map[string]bool, len(list.Users))
	normalizedUsers := make([]model.AccessListUser, 0, len(list.Users))
	for index, user := range list.Users {
		user.Username = strings.TrimSpace(user.Username)
		if !usernamePattern.MatchString(user.Username) {
			return &ValidationError{Field: "users", Message: fmt.Sprintf("user %d username is invalid", index+1)}
		}
		if seenUsers[user.Username] {
			return &ValidationError{Field: "users", Message: fmt.Sprintf("username %q is duplicated", user.Username)}
		}
		seenUsers[user.Username] = true
		if !isValidStoredPasswordHash(user.PasswordHash) {
			return &ValidationError{Field: "users", Message: fmt.Sprintf("user %q has an invalid password hash", user.Username)}
		}
		if strings.ContainsAny(user.PasswordHash, "\r\n:") {
			return &ValidationError{Field: "users", Message: fmt.Sprintf("user %q has an invalid password hash", user.Username)}
		}
		normalizedUsers = append(normalizedUsers, user)
	}
	list.Users = normalizedUsers
	return nil
}

// HashPassword validates a basic-auth password and returns a bcrypt hash
// in htpasswd crypt format.
//
// bcrypt (recognized by libcrypt on glibc and musl) replaces the legacy
// unsalted SHA-1 {SHA} scheme for newly stored passwords. Existing {SHA}
// hashes keep working until the user's password is changed; the file
// therefore may legitimately mix both formats. Basic-auth credentials
// must nevertheless only ride HTTPS-only proxy hosts.
func HashPassword(value string) (string, error) {
	characters := utf8.RuneCountInString(value)
	if characters < MinPasswordLength {
		return "", &ValidationError{Field: "users", Message: fmt.Sprintf("password must be at least %d characters", MinPasswordLength)}
	}
	if characters > MaxPasswordLength {
		return "", &ValidationError{Field: "users", Message: fmt.Sprintf("password must be at most %d characters", MaxPasswordLength)}
	}
	if strings.ContainsAny(value, "\r\n\x00") {
		return "", &ValidationError{Field: "users", Message: "password contains invalid characters"}
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(value), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("hash basic-auth password: %w", err)
	}
	return string(hash), nil
}

// isValidStoredPasswordHash accepts bcrypt hashes and the legacy htpasswd
// {SHA} form so previously stored users keep authenticating.
func isValidStoredPasswordHash(hash string) bool {
	if hash == "" {
		return false
	}
	if strings.ContainsAny(hash, "\r\n:") {
		return false
	}
	if strings.HasPrefix(hash, "{SHA}") && len(hash) > len("{SHA}") {
		return true
	}
	return strings.HasPrefix(hash, "$2a$") ||
		strings.HasPrefix(hash, "$2b$") ||
		strings.HasPrefix(hash, "$2y$")
}

// AuthFilePath returns the deterministic htpasswd path for an access list.
func AuthFilePath(dataDir string, id int64) (string, error) {
	base, err := filepath.Abs(filepath.Join(dataDir, "access-lists", strconv.FormatInt(id, 10)))
	if err != nil {
		return "", fmt.Errorf("resolve access list directory: %w", err)
	}
	return filepath.Join(base, "htpasswd"), nil
}

// WriteAuthFile atomically writes the htpasswd file for an access list.
func WriteAuthFile(dataDir string, id int64, users []model.AccessListUser) (string, error) {
	path, err := AuthFilePath(dataDir, id)
	if err != nil {
		return "", err
	}
	if len(users) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return "", fmt.Errorf("remove access list auth file: %w", err)
		}
		_ = os.Remove(filepath.Dir(path))
		return path, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return "", fmt.Errorf("create access list directory: %w", err)
	}
	var content strings.Builder
	for _, user := range users {
		content.WriteString(user.Username)
		content.WriteByte(':')
		content.WriteString(user.PasswordHash)
		content.WriteByte('\n')
	}
	if err := writeFileAtomic(path, []byte(content.String()), 0o640); err != nil {
		return "", fmt.Errorf("write access list auth file: %w", err)
	}
	return path, nil
}

// RemoveAuthFiles deletes all generated files for an access list.
func RemoveAuthFiles(dataDir string, id int64) error {
	directory, err := filepath.Abs(filepath.Join(dataDir, "access-lists", strconv.FormatInt(id, 10)))
	if err != nil {
		return fmt.Errorf("resolve access list directory: %w", err)
	}
	if err := os.RemoveAll(directory); err != nil {
		return fmt.Errorf("remove access list files: %w", err)
	}
	return nil
}

// IsValidationError reports whether err is an access list validation error.
func IsValidationError(err error) bool {
	var validationError *ValidationError
	return errors.As(err, &validationError)
}

func normalizeNetwork(value string) (string, error) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix.Masked().String(), nil
	}
	if address, err := netip.ParseAddr(value); err == nil {
		return address.String(), nil
	}
	return "", errors.New("expected an IP address, CIDR range, or all")
}

func writeFileAtomic(path string, content []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".quietgateway-access-*.tmp")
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
