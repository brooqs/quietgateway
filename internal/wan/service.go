package wan

import (
	"context"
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

// passwordFileName stores the PPPoE password under <data-dir>/secrets
// with 0600 permissions. It is never stored in SQLite or returned by the
// API.
const passwordFileName = "pppoe-password"

// Service coordinates persisted configuration, the password secret, and
// the platform backend.
type Service struct {
	store   store.Store
	backend Backend
	dataDir string
	logger  *slog.Logger
	mu      sync.Mutex
}

// NewService creates the WAN management service.
func NewService(store store.Store, backend Backend, dataDir string, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{store: store, backend: backend, dataDir: dataDir, logger: logger}
}

// Available reports whether the platform can manage PPPoE.
func (s *Service) Available() error {
	if s.backend == nil {
		return ErrUnavailable
	}
	return s.backend.Available()
}

func (s *Service) passwordPath() string {
	return filepath.Join(s.dataDir, "secrets", passwordFileName)
}

// HasPassword reports whether a PPPoE password secret is stored.
func (s *Service) HasPassword() bool {
	info, err := os.Stat(s.passwordPath())
	return err == nil && info.Size() > 0
}

func (s *Service) readPassword() (string, error) {
	data, err := os.ReadFile(s.passwordPath())
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(data), "\r\n"), nil
}

func (s *Service) writePassword(password string) error {
	if err := ValidatePassword(password); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.passwordPath()), 0o700); err != nil {
		return fmt.Errorf("create secrets directory: %w", err)
	}
	if err := os.WriteFile(s.passwordPath(), []byte(password+"\n"), 0o600); err != nil {
		return fmt.Errorf("write pppoe password: %w", err)
	}
	return nil
}

// Config returns the persisted WAN configuration with HasPassword set.
func (s *Service) Config(ctx context.Context) (model.WANConfig, error) {
	cfg, err := s.store.GetWANConfig(ctx)
	if err != nil {
		return model.WANConfig{}, err
	}
	cfg.HasPassword = s.HasPassword()
	return cfg, nil
}

// Interfaces lists candidate ethernet interfaces for the WAN form.
func (s *Service) Interfaces() ([]InterfaceInfo, error) {
	if s.backend == nil {
		return []InterfaceInfo{}, nil
	}
	interfaces, err := s.backend.Interfaces()
	if err != nil {
		return nil, err
	}
	if interfaces == nil {
		interfaces = []InterfaceInfo{}
	}
	return interfaces, nil
}

// Status returns the live WAN status.
func (s *Service) Status(ctx context.Context) (Status, error) {
	cfg, err := s.store.GetWANConfig(ctx)
	if err != nil {
		return Status{}, err
	}
	status := Status{
		PasswordSet:       s.HasPassword(),
		PlatformSupported: s.backend != nil && s.backend.Available() == nil,
	}
	if !status.PlatformSupported {
		return status, nil
	}
	state, err := s.backend.State(ctx, cfg)
	if err != nil {
		return status, fmt.Errorf("read wan state: %w", err)
	}
	status.Connected = state.Connected
	status.Address = state.Address
	status.UptimeSeconds = state.UptimeSeconds
	return status, nil
}

// SaveConfig validates and persists the WAN settings. An empty password
// keeps the stored one; when enabled, the link is brought up, otherwise
// it is stopped.
func (s *Service) SaveConfig(ctx context.Context, cfg model.WANConfig, newPassword string) (model.WANConfig, Status, error) {
	if cfg.MTU == 0 {
		cfg.MTU = DefaultMTU
	}
	if cfg.PPPInterface == "" {
		cfg.PPPInterface = DefaultPPPInterface
	}
	if err := Validate(cfg); err != nil {
		return model.WANConfig{}, Status{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	password := newPassword
	if password == "" {
		existing, err := s.readPassword()
		if err != nil && cfg.Enabled {
			return model.WANConfig{}, Status{}, fmt.Errorf("a PPPoE password is required to enable WAN")
		}
		password = existing
	} else if err := s.writePassword(password); err != nil {
		return model.WANConfig{}, Status{}, err
	}

	if err := s.store.SaveWANConfig(ctx, cfg); err != nil {
		return model.WANConfig{}, Status{}, err
	}
	if password != "" {
		if err := s.backend.Apply(cfg, password); err != nil {
			return model.WANConfig{}, Status{}, fmt.Errorf("apply pppd configuration: %w", err)
		}
	}
	if cfg.Enabled {
		if err := s.backend.Up(ctx, cfg, password); err != nil {
			return model.WANConfig{}, Status{}, fmt.Errorf("connect pppoe: %w", err)
		}
	} else {
		_ = s.backend.Down(ctx, cfg)
	}
	saved, err := s.Config(ctx)
	if err != nil {
		return model.WANConfig{}, Status{}, err
	}
	status, err := s.Status(ctx)
	if err != nil {
		return model.WANConfig{}, Status{}, err
	}
	return saved, status, nil
}

// AutoConnect brings the WAN link up at startup when it was left enabled.
// It retries with a short delay so a booting host has time to bring the
// uplink interface up; it returns as soon as pppd has been started.
func (s *Service) AutoConnect(ctx context.Context) {
	cfg, err := s.store.GetWANConfig(ctx)
	if err != nil {
		s.logger.Warn("wan autoconnect: read config", "error", err)
		return
	}
	if !cfg.Enabled {
		return
	}
	if !s.HasPassword() {
		s.logger.Warn("wan autoconnect: enabled but no stored password")
		return
	}
	for attempt := 1; attempt <= 24; attempt++ {
		if ctx.Err() != nil {
			return
		}
		if _, err := s.Up(ctx); err == nil {
			s.logger.Info("wan autoconnect started", "interface", cfg.PPPInterface, "ethernet", cfg.EthernetInterface)
			return
		} else {
			s.logger.Warn("wan autoconnect attempt failed", "attempt", attempt, "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

// Up starts the PPPoE link with the saved configuration.
func (s *Service) Up(ctx context.Context) (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.store.GetWANConfig(ctx)
	if err != nil {
		return Status{}, err
	}
	if err := Validate(cfg); err != nil {
		return Status{}, err
	}
	password, err := s.readPassword()
	if err != nil {
		return Status{}, fmt.Errorf("a PPPoE password is required to connect")
	}
	if err := s.backend.Apply(cfg, password); err != nil {
		return Status{}, fmt.Errorf("apply pppd configuration: %w", err)
	}
	if err := s.backend.Up(ctx, cfg, password); err != nil {
		return Status{}, fmt.Errorf("connect pppoe: %w", err)
	}
	cfg.Enabled = true
	if err := s.store.SaveWANConfig(ctx, cfg); err != nil {
		return Status{}, err
	}
	return s.Status(ctx)
}

// Down stops the PPPoE link.
func (s *Service) Down(ctx context.Context) (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.store.GetWANConfig(ctx)
	if err != nil {
		return Status{}, err
	}
	if err := s.backend.Down(ctx, cfg); err != nil {
		s.logger.Warn("pppoe down failed", "error", err)
	}
	cfg.Enabled = false
	if err := s.store.SaveWANConfig(ctx, cfg); err != nil {
		return Status{}, err
	}
	return s.Status(ctx)
}

// RemovePassword deletes the stored PPPoE password secret.
func (s *Service) RemovePassword() error {
	if err := os.Remove(s.passwordPath()); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
