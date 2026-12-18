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
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/brooqs/quietgateway/internal/model"
)

func (s *Service) sshKeyPath(id int64) string {
	return filepath.Join(s.dataDir, "secrets", "edge-node-"+strconv.FormatInt(id, 10)+".ssh-key")
}

func (s *Service) writeSSHKey(id int64, keyPEM []byte) error {
	dir := filepath.Join(s.dataDir, "secrets")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create secrets directory: %w", err)
	}
	temp, err := os.CreateTemp(dir, ".edge-node-ssh-*.tmp")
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
	return os.Rename(name, s.sshKeyPath(id))
}

func (s *Service) removeSSHKey(id int64) {
	if err := os.Remove(s.sshKeyPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.logger.Warn("remove edge node ssh key", "id", id, "error", err)
	}
}

func generateEdgeSSHKey(id int64) (keyPEM []byte, publicLine string, err error) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("generate ed25519 key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(privateKey, "quietgateway-edge-"+strconv.FormatInt(id, 10))
	if err != nil {
		return nil, "", fmt.Errorf("marshal edge ssh key: %w", err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		return nil, "", fmt.Errorf("create ssh signer: %w", err)
	}
	publicLine = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) +
		" quietgateway-edge-" + strconv.FormatInt(id, 10)
	return pem.EncodeToMemory(block), publicLine, nil
}

// ensureSSHKey loads the node's managed Ed25519 key, generating and storing
// it (0600) when missing (for nodes created before managed keys existed).
func (s *Service) ensureSSHKey(id int64) (ssh.Signer, string, error) {
	data, err := os.ReadFile(s.sshKeyPath(id))
	if err == nil {
		signer, parseErr := ssh.ParsePrivateKey(data)
		if parseErr != nil {
			return nil, "", fmt.Errorf("parse edge node ssh key: %w", parseErr)
		}
		publicLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) +
			" quietgateway-edge-" + strconv.FormatInt(id, 10)
		return signer, publicLine, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("read edge node ssh key: %w", err)
	}
	keyPEM, publicLine, err := generateEdgeSSHKey(id)
	if err != nil {
		return nil, "", err
	}
	if err := s.writeSSHKey(id, keyPEM); err != nil {
		return nil, "", err
	}
	signer, err := ssh.ParsePrivateKey(keyPEM)
	if err != nil {
		return nil, "", fmt.Errorf("parse generated edge ssh key: %w", err)
	}
	return signer, publicLine, nil
}

// SSHPublicKey returns the node's managed public key and a copyable
// authorized_keys install command. The private key never leaves the hub.
func (s *Service) SSHPublicKey(ctx context.Context, id int64) (publicKey string, installCommand string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.store.EdgeNodeByID(ctx, id); err != nil {
		return "", "", err
	}
	_, publicLine, err := s.ensureSSHKey(id)
	if err != nil {
		return "", "", err
	}
	quoted := "'" + strings.ReplaceAll(publicLine, "'", `'\''`) + "'"
	command := "mkdir -p ~/.ssh && chmod 700 ~/.ssh && grep -qxF " + quoted +
		" ~/.ssh/authorized_keys 2>/dev/null || echo " + quoted + " >> ~/.ssh/authorized_keys; chmod 600 ~/.ssh/authorized_keys"
	return publicLine, command, nil
}

// EdgeNodeWithKey is a convenience wrapper used by handlers.
func (s *Service) SSHKeyInfo(ctx context.Context, id int64) (model.EdgeNode, string, string, error) {
	edgeNode, err := s.store.EdgeNodeByID(ctx, id)
	if err != nil {
		return model.EdgeNode{}, "", "", err
	}
	publicKey, installCommand, err := s.SSHPublicKey(ctx, id)
	if err != nil {
		return model.EdgeNode{}, "", "", err
	}
	return edgeNode, publicKey, installCommand, nil
}
