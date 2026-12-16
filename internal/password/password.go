// Package password provides the password policy and hashing helpers used by
// quietgateway. Bcrypt is limited to 72 bytes of input, so passwords are SHA-256
// pre-hashed before bcrypt. The prefix keeps legacy bcrypt-only hashes
// verifiable during the mandatory password-rotation period.
package password

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

const (
	minimumCharacters = 12
	maximumCharacters = 128
	prehashedPrefix   = "sha256-bcrypt-v1:"
)

var (
	// ErrTooShort indicates that a password does not meet the minimum length.
	ErrTooShort = errors.New("password must contain at least 12 characters")
	// ErrTooLong indicates that a password exceeds the maximum length.
	ErrTooLong = errors.New("password must contain at most 128 characters")
)

// Validate checks the password policy without modifying the password.
func Validate(value string) error {
	characters := utf8.RuneCountInString(value)
	if characters < minimumCharacters {
		return ErrTooShort
	}
	if characters > maximumCharacters {
		return ErrTooLong
	}
	return nil
}

// Hash validates and hashes a password for storage.
func Hash(value string) (string, error) {
	if err := Validate(value); err != nil {
		return "", err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(prehash(value)), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return prehashedPrefix + string(hash), nil
}

// Verify checks a password against a current or legacy stored hash.
func Verify(storedHash, value string) bool {
	if strings.HasPrefix(storedHash, prehashedPrefix) {
		return bcrypt.CompareHashAndPassword(
			[]byte(strings.TrimPrefix(storedHash, prehashedPrefix)),
			[]byte(prehash(value)),
		) == nil
	}
	return bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(value)) == nil
}

func prehash(value string) string {
	digest := sha256.Sum256([]byte(value))
	return base64.RawStdEncoding.EncodeToString(digest[:])
}
