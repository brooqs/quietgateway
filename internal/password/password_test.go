package password

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestHashAndVerify(t *testing.T) {
	hash, err := Hash("a-strong-test-password")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if !Verify(hash, "a-strong-test-password") {
		t.Fatal("expected password to verify")
	}
	if Verify(hash, "a-different-password") {
		t.Fatal("expected wrong password to fail verification")
	}
}

func TestHashSupportsPasswordsLongerThanBcryptLimit(t *testing.T) {
	value := strings.Repeat("long-password-", 8)
	if len(value) <= 72 {
		t.Fatal("test password must exceed bcrypt's input limit")
	}
	hash, err := Hash(value)
	if err != nil {
		t.Fatalf("hash long password: %v", err)
	}
	if !Verify(hash, value) {
		t.Fatal("expected long password to verify")
	}
}

func TestVerifySupportsLegacyBcryptHashes(t *testing.T) {
	legacy, err := bcrypt.GenerateFromPassword([]byte("legacy-password-value"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("create legacy hash: %v", err)
	}
	if !Verify(string(legacy), "legacy-password-value") {
		t.Fatal("expected legacy bcrypt hash to verify")
	}
}

func TestValidateCharacterLimits(t *testing.T) {
	if err := Validate(strings.Repeat("a", 11)); !errors.Is(err, ErrTooShort) {
		t.Fatalf("expected short password error, got %v", err)
	}
	if err := Validate(strings.Repeat("a", 12)); err != nil {
		t.Fatalf("expected minimum-length password to be accepted: %v", err)
	}
	if err := Validate(strings.Repeat("a", 128)); err != nil {
		t.Fatalf("expected maximum-length password to be accepted: %v", err)
	}
	if err := Validate(strings.Repeat("a", 129)); !errors.Is(err, ErrTooLong) {
		t.Fatalf("expected long password error, got %v", err)
	}
}
