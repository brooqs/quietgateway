package nodehub

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/brooqs/quietgateway/internal/model"
)

const managementKeyFileName = "edge-ssh-key"

func (s *Service) managementKeyPath() string {
	return filepath.Join(s.dataDir, "secrets", managementKeyFileName)
}

func (s *Service) writeManagementKey(keyPEM []byte) error {
	dir := filepath.Join(s.dataDir, "secrets")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create secrets directory: %w", err)
	}
	temp, err := os.CreateTemp(dir, ".edge-ssh-*.tmp")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer os.Remove(name)
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(keyPEM); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(name, s.managementKeyPath())
}

func generateManagementSSHKey() (keyPEM []byte, publicLine string, err error) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("generate ed25519 key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(privateKey, "quietgateway-management")
	if err != nil {
		return nil, "", fmt.Errorf("marshal management ssh key: %w", err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		return nil, "", fmt.Errorf("create ssh signer: %w", err)
	}
	publicLine = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " quietgateway-management"
	return pem.EncodeToMemory(block), publicLine, nil
}

// ensureManagementKey loads the single hub-wide Ed25519 management key,
// generating and storing it (0600) on first use.
func (s *Service) ensureManagementKey() (ssh.Signer, string, error) {
	data, err := os.ReadFile(s.managementKeyPath())
	if err == nil {
		signer, parseErr := ssh.ParsePrivateKey(data)
		if parseErr != nil {
			return nil, "", fmt.Errorf("parse management ssh key: %w", parseErr)
		}
		publicLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " quietgateway-management"
		return signer, publicLine, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("read management ssh key: %w", err)
	}
	keyPEM, publicLine, err := generateManagementSSHKey()
	if err != nil {
		return nil, "", err
	}
	if err := s.writeManagementKey(keyPEM); err != nil {
		return nil, "", err
	}
	signer, err := ssh.ParsePrivateKey(keyPEM)
	if err != nil {
		return nil, "", fmt.Errorf("parse generated management ssh key: %w", err)
	}
	return signer, publicLine, nil
}

func authorizedKeysInstallCommand(publicLine string) string {
	quoted := "'" + strings.ReplaceAll(publicLine, "'", `'\''`) + "'"
	return "mkdir -p ~/.ssh && chmod 700 ~/.ssh && grep -qxF " + quoted +
		" ~/.ssh/authorized_keys 2>/dev/null || echo " + quoted + " >> ~/.ssh/authorized_keys; chmod 600 ~/.ssh/authorized_keys"
}

// ManagementSSHKey returns the hub-wide management public key and a
// copyable authorized_keys install command.
func (s *Service) ManagementSSHKey() (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, publicLine, err := s.ensureManagementKey()
	if err != nil {
		return "", "", err
	}
	return publicLine, authorizedKeysInstallCommand(publicLine), nil
}

// RotateManagementSSHKey replaces the management keypair. Existing nodes
// keep working until the old public key is removed from their
// authorized_keys and the new one is installed.
func (s *Service) RotateManagementSSHKey() (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	keyPEM, publicLine, err := generateManagementSSHKey()
	if err != nil {
		return "", "", err
	}
	if err := s.writeManagementKey(keyPEM); err != nil {
		return "", "", err
	}
	return publicLine, authorizedKeysInstallCommand(publicLine), nil
}

// SSHPublicKey is kept as a node-scoped alias returning the shared
// management key.
func (s *Service) SSHPublicKey(ctx context.Context, id int64) (string, string, error) {
	if _, err := s.store.EdgeNodeByID(ctx, id); err != nil {
		return "", "", err
	}
	return s.ManagementSSHKey()
}

// SSHKeyInfo is used by the legacy per-node route.
func (s *Service) SSHKeyInfo(ctx context.Context, id int64) (model.EdgeNode, string, string, error) {
	edgeNode, err := s.store.EdgeNodeByID(ctx, id)
	if err != nil {
		return model.EdgeNode{}, "", "", err
	}
	publicKey, installCommand, err := s.ManagementSSHKey()
	if err != nil {
		return model.EdgeNode{}, "", "", err
	}
	return edgeNode, publicKey, installCommand, nil
}
