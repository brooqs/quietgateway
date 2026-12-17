package wireguard

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/store"
)

// serverKeyFileName is the file name of the server private key inside
// <data-dir>/secrets. The file has 0600 permissions and its content is
// never logged or returned through the API.
const serverKeyFileName = "wireguard-server.key"

// ValidationError marks caller-correctable input problems.
type ValidationError struct{ err error }

func (e *ValidationError) Error() string { return e.err.Error() }
func (e *ValidationError) Unwrap() error { return e.err }

func validationErrorf(format string, args ...any) *ValidationError {
	return &ValidationError{err: fmt.Errorf(format, args...)}
}

// Service coordinates persistence, key material, and the platform backend
// for the WireGuard module. Every mutating operation holds mu so backend
// applications are serialized.
type Service struct {
	store   store.Store
	backend Backend
	dataDir string
	logger  *slog.Logger
	mu      sync.Mutex
}

// NewService creates a WireGuard management service. dataDir is the
// application data directory used for the server private key file.
func NewService(store store.Store, backend Backend, dataDir string, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{store: store, backend: backend, dataDir: dataDir, logger: logger}
}

// Available reports whether the current platform can host WireGuard.
func (s *Service) Available() error { return s.backend.Available() }

// Config returns the persisted server configuration.
func (s *Service) Config(ctx context.Context) (model.WireGuardConfig, error) {
	return s.store.GetWireGuardConfig(ctx)
}

// SaveConfig validates and persists the server configuration. When the
// configuration is enabled, the interface is applied through the backend;
// a failed application reverts the enabled flag so the stored state never
// claims a running interface that does not exist.
func (s *Service) SaveConfig(ctx context.Context, cfg model.WireGuardConfig) (model.WireGuardConfig, error) {
	if err := ValidateConfig(cfg); err != nil {
		return model.WireGuardConfig{}, err
	}
	serverAddress, err := ServerAddressFromSubnet(cfg.SubnetCIDR)
	if err != nil {
		return model.WireGuardConfig{}, validationErrorf("subnet is not usable: %v", err)
	}
	cfg.ServerAddress = serverAddress

	s.mu.Lock()
	defer s.mu.Unlock()

	cfg, privateKey, err := s.ensureServerKeys(ctx, cfg)
	if err != nil {
		return model.WireGuardConfig{}, err
	}
	if err := ValidateConfig(cfg); err != nil {
		return model.WireGuardConfig{}, err
	}

	if cfg.Enabled {
		peers, err := s.store.ListWireGuardPeers(ctx)
		if err != nil {
			return model.WireGuardConfig{}, fmt.Errorf("list peers: %w", err)
		}
		// The backend receives the private key directly; the rendered
		// configuration is never logged or persisted.
		if err := s.backend.Apply(ctx, cfg, privateKey, enabledPeers(peers)); err != nil {
			s.logger.Error("wireguard apply failed", "error", err)
			cfg.Enabled = false
			if saveErr := s.store.SaveWireGuardConfig(ctx, cfg); saveErr != nil {
				return model.WireGuardConfig{}, fmt.Errorf("persist config after failed apply: %w", saveErr)
			}
			return model.WireGuardConfig{}, fmt.Errorf("apply wireguard interface: %w", err)
		}
	} else {
		if err := s.backend.Down(ctx, cfg); err != nil {
			s.logger.Error("wireguard down failed", "error", err)
		}
	}
	if err := s.store.SaveWireGuardConfig(ctx, cfg); err != nil {
		return model.WireGuardConfig{}, fmt.Errorf("persist config: %w", err)
	}
	return cfg, nil
}

// RestoreOnBoot re-applies an enabled WireGuard server configuration at
// startup. Kernel interfaces do not survive a reboot; this recreates the
// managed interface and peers without flipping the persisted enabled flag
// on transient failures. It retries briefly while the host boots.
func (s *Service) RestoreOnBoot(ctx context.Context) {
	cfg, err := s.store.GetWireGuardConfig(ctx)
	if err != nil {
		s.logger.Warn("wireguard boot restore: read config", "error", err)
		return
	}
	if !cfg.Enabled {
		return
	}
	for attempt := 1; attempt <= 24; attempt++ {
		if ctx.Err() != nil {
			return
		}
		if err := s.restoreNow(ctx); err == nil {
			s.logger.Info("wireguard interface restored", "interface", cfg.InterfaceName)
			return
		} else {
			s.logger.Warn("wireguard boot restore attempt failed", "attempt", attempt, "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

// restoreNow applies the persisted enabled configuration once.
func (s *Service) restoreNow(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.store.GetWireGuardConfig(ctx)
	if err != nil {
		return fmt.Errorf("read config: %w", err)
	}
	if !cfg.Enabled {
		return nil
	}
	privateKey, err := s.ensureServerPrivateKey(ctx, &cfg)
	if err != nil {
		return err
	}
	peers, err := s.store.ListWireGuardPeers(ctx)
	if err != nil {
		return fmt.Errorf("list peers: %w", err)
	}
	if err := s.backend.Apply(ctx, cfg, privateKey, enabledPeers(peers)); err != nil {
		return fmt.Errorf("apply wireguard interface: %w", err)
	}
	return nil
}

// Peers lists peers and enriches them with live status when the interface
// is running.
func (s *Service) Peers(ctx context.Context) ([]model.WireGuardPeer, error) {
	cfg, err := s.store.GetWireGuardConfig(ctx)
	if err != nil {
		return nil, err
	}
	peers, err := s.store.ListWireGuardPeers(ctx)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		return peers, nil
	}
	statuses, err := s.backend.Status(ctx, cfg)
	if err != nil {
		// Status is best-effort; the peer list stays usable without it.
		s.logger.Error("wireguard status failed", "error", err)
		return peers, nil
	}
	byKey := make(map[string]PeerStatus, len(statuses))
	for _, status := range statuses {
		byKey[status.PublicKey] = status
	}
	for index := range peers {
		if status, ok := byKey[peers[index].PublicKey]; ok {
			peers[index].LastHandshake = status.LastHandshake
			peers[index].RxBytes = status.RxBytes
			peers[index].TxBytes = status.TxBytes
		}
	}
	return peers, nil
}

// CreatePeer allocates a tunnel address, generates a one-time client key
// pair, persists the peer, and returns the client configuration exactly
// once. The client private key is not stored anywhere.
func (s *Service) CreatePeer(ctx context.Context, name, note string) (model.WireGuardPeer, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cfg, err := s.store.GetWireGuardConfig(ctx)
	if err != nil {
		return model.WireGuardPeer{}, "", err
	}
	if err := ValidateConfig(cfg); err != nil {
		return model.WireGuardPeer{}, "", validationErrorf("server configuration must be valid first: %v", err)
	}
	if strings.TrimSpace(cfg.EndpointHost) == "" {
		return model.WireGuardPeer{}, "", validationErrorf("configure the endpoint host before creating peers")
	}
	cfg.ServerAddress, err = ServerAddressFromSubnet(cfg.SubnetCIDR)
	if err != nil {
		return model.WireGuardPeer{}, "", validationErrorf("subnet is not usable: %v", err)
	}
	privateKey, err := s.ensureServerPrivateKey(ctx, &cfg)
	if err != nil {
		return model.WireGuardPeer{}, "", err
	}

	existing, err := s.store.ListWireGuardPeers(ctx)
	if err != nil {
		return model.WireGuardPeer{}, "", fmt.Errorf("list peers: %w", err)
	}
	taken := make([]string, 0, len(existing))
	for _, peer := range existing {
		taken = append(taken, peer.Address)
	}
	address, err := AllocatePeerAddress(cfg.SubnetCIDR, taken)
	if err != nil {
		return model.WireGuardPeer{}, "", validationErrorf("cannot allocate peer address: %v", err)
	}

	clientPrivateKey, err := GeneratePrivateKey()
	if err != nil {
		return model.WireGuardPeer{}, "", fmt.Errorf("generate client private key: %w", err)
	}
	clientPublicKey, err := PublicKeyFromPrivate(clientPrivateKey)
	if err != nil {
		return model.WireGuardPeer{}, "", fmt.Errorf("derive client public key: %w", err)
	}

	peer := model.WireGuardPeer{
		Name:      strings.TrimSpace(name),
		Note:      note,
		Address:   address,
		PublicKey: clientPublicKey,
		Enabled:   true,
	}
	if err := ValidatePeer(peer); err != nil {
		return model.WireGuardPeer{}, "", err
	}

	created, err := s.store.CreateWireGuardPeer(ctx, peer)
	if err != nil {
		return model.WireGuardPeer{}, "", err
	}

	if cfg.Enabled {
		if err := s.applyServer(ctx, cfg, privateKey, existing, created); err != nil {
			if deleteErr := s.store.DeleteWireGuardPeer(ctx, created.ID); deleteErr != nil {
				s.logger.Error("delete peer after failed apply", "peer_id", created.ID, "error", deleteErr)
			}
			return model.WireGuardPeer{}, "", err
		}
	}

	clientConfig, err := RenderClientConfig(cfg, created, clientPrivateKey)
	if err != nil {
		// The stored peer is valid, but the one-time config could not be
		// produced; remove the peer so no unusable enrollment remains.
		if deleteErr := s.store.DeleteWireGuardPeer(ctx, created.ID); deleteErr != nil {
			s.logger.Error("delete peer after failed client config", "peer_id", created.ID, "error", deleteErr)
		}
		return model.WireGuardPeer{}, "", err
	}
	return created, clientConfig, nil
}

// UpdatePeer changes peer metadata or enabled state. The tunnel address
// and public key are managed by the service and cannot be changed here.
func (s *Service) UpdatePeer(ctx context.Context, id int64, name, note string, enabled bool) (model.WireGuardPeer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, err := s.store.WireGuardPeerByID(ctx, id)
	if err != nil {
		return model.WireGuardPeer{}, err
	}
	cfg, err := s.store.GetWireGuardConfig(ctx)
	if err != nil {
		return model.WireGuardPeer{}, err
	}
	privateKey, err := s.ensureServerPrivateKey(ctx, &cfg)
	if err != nil {
		return model.WireGuardPeer{}, err
	}

	existing.Name = strings.TrimSpace(name)
	existing.Note = note
	existing.Enabled = enabled
	if err := ValidatePeer(existing); err != nil {
		return model.WireGuardPeer{}, err
	}
	if err := s.store.UpdateWireGuardPeer(ctx, existing); err != nil {
		return model.WireGuardPeer{}, err
	}

	if cfg.Enabled {
		peers, err := s.store.ListWireGuardPeers(ctx)
		if err != nil {
			return model.WireGuardPeer{}, fmt.Errorf("list peers: %w", err)
		}
		if err := s.backend.Apply(ctx, cfg, privateKey, enabledPeers(peers)); err != nil {
			return model.WireGuardPeer{}, fmt.Errorf("apply wireguard interface: %w", err)
		}
	}
	return existing, nil
}

// RotatePeer replaces the client key pair of an existing peer. The new
// client private key is returned inside the one-time configuration and is
// never persisted.
func (s *Service) RotatePeer(ctx context.Context, id int64) (model.WireGuardPeer, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, err := s.store.WireGuardPeerByID(ctx, id)
	if err != nil {
		return model.WireGuardPeer{}, "", err
	}
	cfg, err := s.store.GetWireGuardConfig(ctx)
	if err != nil {
		return model.WireGuardPeer{}, "", err
	}
	if err := ValidateConfig(cfg); err != nil {
		return model.WireGuardPeer{}, "", validationErrorf("server configuration must be valid first: %v", err)
	}
	if strings.TrimSpace(cfg.EndpointHost) == "" {
		return model.WireGuardPeer{}, "", validationErrorf("configure the endpoint host before rotating peers")
	}
	privateKey, err := s.ensureServerPrivateKey(ctx, &cfg)
	if err != nil {
		return model.WireGuardPeer{}, "", err
	}

	clientPrivateKey, err := GeneratePrivateKey()
	if err != nil {
		return model.WireGuardPeer{}, "", fmt.Errorf("generate client private key: %w", err)
	}
	clientPublicKey, err := PublicKeyFromPrivate(clientPrivateKey)
	if err != nil {
		return model.WireGuardPeer{}, "", fmt.Errorf("derive client public key: %w", err)
	}

	previousKey := existing.PublicKey
	existing.PublicKey = clientPublicKey
	if err := s.store.UpdateWireGuardPeer(ctx, existing); err != nil {
		return model.WireGuardPeer{}, "", err
	}

	if cfg.Enabled {
		peers, err := s.store.ListWireGuardPeers(ctx)
		if err != nil {
			return model.WireGuardPeer{}, "", fmt.Errorf("list peers: %w", err)
		}
		if err := s.backend.Apply(ctx, cfg, privateKey, enabledPeers(peers)); err != nil {
			existing.PublicKey = previousKey
			if restoreErr := s.store.UpdateWireGuardPeer(ctx, existing); restoreErr != nil {
				s.logger.Error("restore peer key after failed apply", "peer_id", id, "error", restoreErr)
			}
			return model.WireGuardPeer{}, "", fmt.Errorf("apply wireguard interface: %w", err)
		}
	}

	clientConfig, err := RenderClientConfig(cfg, existing, clientPrivateKey)
	if err != nil {
		return model.WireGuardPeer{}, "", err
	}
	return existing, clientConfig, nil
}

// DeletePeer removes a peer and reapplies the interface when running.
func (s *Service) DeletePeer(ctx context.Context, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.store.DeleteWireGuardPeer(ctx, id); err != nil {
		return err
	}
	cfg, err := s.store.GetWireGuardConfig(ctx)
	if err != nil {
		return err
	}
	if cfg.Enabled {
		privateKey, err := s.ensureServerPrivateKey(ctx, &cfg)
		if err != nil {
			return err
		}
		peers, err := s.store.ListWireGuardPeers(ctx)
		if err != nil {
			return fmt.Errorf("list peers: %w", err)
		}
		if err := s.backend.Apply(ctx, cfg, privateKey, enabledPeers(peers)); err != nil {
			return fmt.Errorf("apply wireguard interface: %w", err)
		}
	}
	return nil
}

// Status returns live peer status from the backend.
func (s *Service) Status(ctx context.Context) ([]PeerStatus, error) {
	cfg, err := s.store.GetWireGuardConfig(ctx)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		return []PeerStatus{}, nil
	}
	return s.backend.Status(ctx, cfg)
}

// applyServer applies the server configuration with the current peer
// list (the just-created peer appended).
func (s *Service) applyServer(ctx context.Context, cfg model.WireGuardConfig, privateKey string, base []model.WireGuardPeer, created model.WireGuardPeer) error {
	peers := append(append([]model.WireGuardPeer(nil), base...), created)
	if err := s.backend.Apply(ctx, cfg, privateKey, enabledPeers(peers)); err != nil {
		return fmt.Errorf("apply wireguard interface: %w", err)
	}
	return nil
}

// ensureServerKeys loads or creates the server key pair and stores the
// public key in the configuration.
func (s *Service) ensureServerKeys(ctx context.Context, cfg model.WireGuardConfig) (model.WireGuardConfig, string, error) {
	privateKey, err := s.ensureServerPrivateKey(ctx, &cfg)
	if err != nil {
		return model.WireGuardConfig{}, "", err
	}
	return cfg, privateKey, nil
}

func (s *Service) ensureServerPrivateKey(ctx context.Context, cfg *model.WireGuardConfig) (string, error) {
	path := s.serverKeyPath()
	data, err := os.ReadFile(path)
	if err == nil {
		privateKey := strings.TrimSpace(string(data))
		if privateKey != "" {
			publicKey, deriveErr := PublicKeyFromPrivate(privateKey)
			if deriveErr != nil {
				return "", fmt.Errorf("stored server key is invalid: %w", deriveErr)
			}
			if cfg.PublicKey != publicKey {
				cfg.PublicKey = publicKey
				if err := s.store.SaveWireGuardConfig(ctx, *cfg); err != nil {
					return "", fmt.Errorf("persist server public key: %w", err)
				}
			}
			return privateKey, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read server key file: %w", err)
	}

	privateKey, err := GeneratePrivateKey()
	if err != nil {
		return "", fmt.Errorf("generate server private key: %w", err)
	}
	publicKey, err := PublicKeyFromPrivate(privateKey)
	if err != nil {
		return "", fmt.Errorf("derive server public key: %w", err)
	}
	keyDir := filepath.Dir(path)
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return "", fmt.Errorf("create secrets directory: %w", err)
	}
	if err := os.WriteFile(path, []byte(privateKey+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("write server private key: %w", err)
	}
	cfg.PublicKey = publicKey
	if err := s.store.SaveWireGuardConfig(ctx, *cfg); err != nil {
		return "", fmt.Errorf("persist server public key: %w", err)
	}
	s.logger.Info("generated wireguard server key pair")
	return privateKey, nil
}

func (s *Service) serverKeyPath() string {
	return filepath.Join(s.dataDir, "secrets", serverKeyFileName)
}
