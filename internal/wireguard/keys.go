package wireguard

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"golang.org/x/crypto/curve25519"
)

// keyEncoding is WireGuard's key format: 32 raw bytes, unpadded base64.
var keyEncoding = base64.RawStdEncoding

// GeneratePrivateKey returns a new WireGuard private key as unpadded
// base64. The key is clamped per the Curve25519 conventions used by
// WireGuard tools.
func GeneratePrivateKey() (string, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	clampPrivateKey(key)
	return keyEncoding.EncodeToString(key), nil
}

// PublicKeyFromPrivate derives the WireGuard public key for a base64
// encoded private key.
func PublicKeyFromPrivate(privateKeyBase64 string) (string, error) {
	privateKey, err := keyEncoding.DecodeString(privateKeyBase64)
	if err != nil {
		return "", fmt.Errorf("decode private key: %w", err)
	}
	if len(privateKey) != 32 {
		return "", fmt.Errorf("private key must be 32 bytes, got %d", len(privateKey))
	}
	publicKey, err := curve25519.X25519(privateKey, curve25519.Basepoint)
	if err != nil {
		return "", fmt.Errorf("derive public key: %w", err)
	}
	return keyEncoding.EncodeToString(publicKey), nil
}

// DecodePublicKey validates a base64 encoded WireGuard public key and
// returns the raw 32 bytes.
func DecodePublicKey(publicKeyBase64 string) ([]byte, error) {
	publicKey, err := keyEncoding.DecodeString(publicKeyBase64)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(publicKey) != 32 {
		return nil, fmt.Errorf("public key must be 32 bytes, got %d", len(publicKey))
	}
	return publicKey, nil
}

// clampPrivateKey applies the standard Curve25519 private key clamping.
func clampPrivateKey(key []byte) {
	key[0] &= 248
	key[31] &= 127
	key[31] |= 64
}
