package firewall

import (
	"context"
	"encoding/json"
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

// knockFileName stores the three knock ports under <data-dir>/secrets
// with 0600 permissions. The values are never returned by the API.
const knockFileName = "knock-ports"

// ErrUnavailable is returned when the nftables executor cannot run
// (non-Linux host or missing nft binary).
var ErrUnavailable = errors.New("nftables firewall is not available on this host")

// Executor applies rulesets through the platform firewall tool.
type Executor interface {
	Available(ctx context.Context) error
	// Apply atomically replaces the managed table with the ruleset text.
	Apply(ctx context.Context, ruleset string) error
	// Delete removes the managed table entirely.
	Delete(ctx context.Context) error
	// FlushSSHSets clears the knock-granted SSH allow sets.
	FlushSSHSets(ctx context.Context) error
}

// Status is the operational view returned by the API and CLI.
type Status struct {
	Mode              Mode       `json:"mode"`
	SecurePending     bool       `json:"securePending"`
	PendingDeadline   *time.Time `json:"pendingDeadline"`
	SSHPort           int        `json:"sshPort"`
	KnockConfigured   bool       `json:"knockConfigured"`
	PlatformSupported bool       `json:"platformSupported"`
	AllowedNetworks   []string   `json:"allowedNetworks"`
	AllowedInterfaces []string   `json:"allowedInterfaces"`
	NATInterface      string     `json:"natInterface"`
	WireGuardEnabled  bool       `json:"wireguardEnabled"`
	TailscaleTrusted  bool       `json:"tailscaleTrusted"`
}

// Manager coordinates firewall state, the nftables executor, and the
// rollback window for unconfirmed vpn transitions.
type Manager struct {
	store   store.Store
	exec    Executor
	dataDir string
	logger  *slog.Logger
	now     func() time.Time

	mu    sync.Mutex
	timer *time.Timer
}

// NewManager creates the firewall manager.
func NewManager(store store.Store, exec Executor, dataDir string, logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	return &Manager{store: store, exec: exec, dataDir: dataDir, logger: logger, now: time.Now}
}

// SetClock overrides the clock for tests.
func (m *Manager) SetClock(now func() time.Time) { m.now = now }

// Available reports whether the platform supports nftables management.
func (m *Manager) Available(ctx context.Context) error {
	if m.exec == nil {
		return ErrUnavailable
	}
	return m.exec.Available(ctx)
}

// Status returns the current firewall state.
func (m *Manager) Status(ctx context.Context) (Status, error) {
	state, err := m.store.GetFirewallState(ctx)
	if err != nil {
		return Status{}, err
	}
	return m.statusFromState(ctx, state), nil
}

func (m *Manager) statusFromState(ctx context.Context, state model.FirewallState) Status {
	wireGuardEnabled := false
	if wg, err := m.store.GetWireGuardConfig(ctx); err == nil {
		wireGuardEnabled = wg.Enabled
	}
	return Status{
		Mode:              Mode(state.Mode),
		SecurePending:     state.SecurePending,
		PendingDeadline:   state.PendingDeadline,
		SSHPort:           state.SSHPort,
		KnockConfigured:   m.knockPortsExist(),
		PlatformSupported: m.exec != nil && m.exec.Available(ctx) == nil,
		AllowedNetworks:   state.AllowedNetworks,
		AllowedInterfaces: state.AllowedInterfaces,
		NATInterface:      state.NATInterface,
		WireGuardEnabled:  wireGuardEnabled,
		TailscaleTrusted:  containsInterface(state.AllowedInterfaces, "tailscale0"),
	}
}

func containsInterface(interfaces []string, target string) bool {
	for _, iface := range interfaces {
		if iface == target {
			return true
		}
	}
	return false
}

// input builds the renderer input from the persisted firewall state and
// the WireGuard server configuration.
func (m *Manager) input(ctx context.Context, state model.FirewallState, knock KnockPorts) (Input, error) {
	wg, err := m.store.GetWireGuardConfig(ctx)
	if err != nil {
		return Input{}, fmt.Errorf("read wireguard config: %w", err)
	}
	sshPort := state.SSHPort
	if sshPort == 0 {
		sshPort = DefaultSSHPort
	}
	input := Input{
		Mode:              Mode(state.Mode),
		SSHPort:           sshPort,
		KnockStageTimeout: KnockStageTimeout,
		SSHAllowTTL:       SSHAllowTTL,
		Knock:             knock,
		AllowedSources:    state.AllowedNetworks,
		AllowedInterfaces: state.AllowedInterfaces,
		NATInterface:      state.NATInterface,
	}
	// Only expose the WireGuard UDP port when the WireGuard module is
	// actually enabled. Headscale/Tailscale mesh access does not require an
	// inbound port; its traffic stays on the trusted tailnet interface.
	if wg.Enabled {
		input.InterfaceName = wg.InterfaceName
		input.WGListenPort = wg.ListenPort
	}
	return input, nil
}

// SetAllowances persists the trusted sources/interfaces (and the optional
// NAT uplink) and re-renders the current mode's ruleset.
func (m *Manager) SetAllowances(ctx context.Context, sources, interfaces []string, natInterface string) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	state, err := m.store.GetFirewallState(ctx)
	if err != nil {
		return Status{}, err
	}
	state.AllowedNetworks = sources
	state.AllowedInterfaces = interfaces
	state.NATInterface = strings.TrimSpace(natInterface)

	input, err := m.buildInput(ctx, &state)
	if err != nil {
		return Status{}, err
	}
	ruleset, err := RenderRuleset(input)
	if err != nil {
		return Status{}, err
	}
	if err := m.exec.Apply(ctx, ruleset); err != nil {
		return Status{}, fmt.Errorf("apply firewall ruleset: %w", err)
	}
	if err := m.store.SaveFirewallState(ctx, state); err != nil {
		return Status{}, fmt.Errorf("persist firewall state: %w", err)
	}
	return m.statusLocked(ctx, state)
}

// Refresh re-renders and applies the ruleset for the persisted firewall
// state. It is used when another module changes firewall inputs, such as a
// WireGuard enable/disable or listen-port change, so the UDP allow rule stays
// in sync without requiring a firewall mode change.
func (m *Manager) Refresh(ctx context.Context) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, err := m.store.GetFirewallState(ctx)
	if err != nil {
		return Status{}, err
	}
	if state.CreatedAt.IsZero() {
		return m.statusLocked(ctx, state)
	}
	input, err := m.buildInput(ctx, &state)
	if err != nil {
		return Status{}, err
	}
	ruleset, err := RenderRuleset(input)
	if err != nil {
		return Status{}, err
	}
	if err := m.exec.Apply(ctx, ruleset); err != nil {
		return Status{}, fmt.Errorf("apply firewall ruleset: %w", err)
	}
	return m.statusLocked(ctx, state)
}

// SetMode transitions the host firewall. Transitions to vpn start the
// rollback window; the release only becomes permanent after ConfirmSecure.
func (m *Manager) SetMode(ctx context.Context, mode Mode) (Status, error) {
	if !ValidMode(string(mode)) {
		return Status{}, fmt.Errorf("unknown firewall mode %q", mode)
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	state, err := m.store.GetFirewallState(ctx)
	if err != nil {
		return Status{}, err
	}
	state.Mode = string(mode)
	state.SecurePending = mode == ModeVPN

	input, err := m.buildInput(ctx, &state)
	if err != nil {
		return Status{}, err
	}
	ruleset, err := RenderRuleset(input)
	if err != nil {
		return Status{}, err
	}
	if err := m.exec.Apply(ctx, ruleset); err != nil {
		return Status{}, fmt.Errorf("apply firewall ruleset: %w", err)
	}

	m.cancelTimerLocked()
	if state.SecurePending {
		deadline := m.now().Add(SecureConfirmWindow)
		state.PendingDeadline = &deadline
		m.startRollbackTimerLocked(deadline)
	} else {
		state.PendingDeadline = nil
	}
	if err := m.store.SaveFirewallState(ctx, state); err != nil {
		return Status{}, fmt.Errorf("persist firewall state: %w", err)
	}
	return m.statusLocked(ctx, state)
}

// ConfirmSecure makes a pending vpn transition permanent and stops the
// rollback timer.
func (m *Manager) ConfirmSecure(ctx context.Context) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, err := m.store.GetFirewallState(ctx)
	if err != nil {
		return Status{}, err
	}
	if state.Mode != string(ModeVPN) || !state.SecurePending {
		return Status{}, fmt.Errorf("no pending secure transition to confirm")
	}
	m.cancelTimerLocked()
	state.SecurePending = false
	state.PendingDeadline = nil
	if err := m.store.SaveFirewallState(ctx, state); err != nil {
		return Status{}, err
	}
	return m.statusLocked(ctx, state)
}

// CloseSSH immediately revokes knock-granted SSH access by flushing the
// allow sets.
func (m *Manager) CloseSSH(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.exec.FlushSSHSets(ctx); err != nil {
		return fmt.Errorf("flush ssh allow sets: %w", err)
	}
	return nil
}

// Panic removes the managed table entirely so direct access depends only
// on provider defaults. Intended as last-resort recovery from a console.
func (m *Manager) Panic(ctx context.Context) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cancelTimerLocked()
	if err := m.exec.Delete(ctx); err != nil {
		return Status{}, fmt.Errorf("delete firewall table: %w", err)
	}
	state, err := m.store.GetFirewallState(ctx)
	if err != nil {
		return Status{}, err
	}
	state.Mode = string(ModeLocal)
	state.SecurePending = false
	state.PendingDeadline = nil
	if err := m.store.SaveFirewallState(ctx, state); err != nil {
		return Status{}, err
	}
	return m.statusLocked(ctx, state)
}

// Start launches the periodic reconciler that enforces pending rollback
// deadlines even when the transition was recorded by the CLI (whose
// process exits after applying the ruleset).
func (m *Manager) Start(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := m.reconcile(ctx); err != nil {
					m.logger.Warn("firewall reconcile", "error", err)
				}
			}
		}
	}()
}

// ReconcileOnce performs a single deadline check (used by tests and the
// boot path).
func (m *Manager) ReconcileOnce(ctx context.Context) error {
	return m.reconcile(ctx)
}

func (m *Manager) reconcile(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, err := m.store.GetFirewallState(ctx)
	if err != nil {
		return err
	}
	if state.Mode != string(ModeVPN) || !state.SecurePending || state.PendingDeadline == nil {
		return nil
	}
	if m.now().Before(*state.PendingDeadline) {
		return nil
	}
	m.logger.Warn("secure transition was not confirmed in time; rolling back to local firewall")
	return m.revertLocked(ctx, &state)
}

// RecoverOnBoot evaluates the persisted state at startup: an expired
// unconfirmed secure transition is rolled back, a live one restarts the
// in-process rollback timer, and a previously configured firewall
// re-applies its persisted ruleset because nftables state does not
// survive a reboot.
func (m *Manager) RecoverOnBoot(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, err := m.store.GetFirewallState(ctx)
	if err != nil {
		return err
	}
	pendingVPN := state.Mode == string(ModeVPN) && state.SecurePending && state.PendingDeadline != nil
	if pendingVPN && m.now().After(*state.PendingDeadline) {
		return m.revertLocked(ctx, &state)
	}
	// CreatedAt is zero only when no firewall state row exists yet (fresh
	// install): never apply a ruleset the administrator has not configured.
	if !state.CreatedAt.IsZero() {
		input, err := m.buildInput(ctx, &state)
		if err != nil {
			return err
		}
		ruleset, err := RenderRuleset(input)
		if err != nil {
			return err
		}
		if err := m.exec.Apply(ctx, ruleset); err != nil {
			return fmt.Errorf("restore firewall ruleset on boot: %w", err)
		}
	}
	if pendingVPN {
		m.startRollbackTimerLocked(*state.PendingDeadline)
	}
	return nil
}

// revertLocked re-applies the local ruleset and clears the pending flag.
// Caller must hold m.mu.
func (m *Manager) revertLocked(ctx context.Context, state *model.FirewallState) error {
	m.cancelTimerLocked()
	state.Mode = string(ModeLocal)
	state.SecurePending = false
	state.PendingDeadline = nil
	input, err := m.buildInput(ctx, state)
	if err != nil {
		return err
	}
	ruleset, err := RenderRuleset(input)
	if err != nil {
		return err
	}
	if err := m.exec.Apply(ctx, ruleset); err != nil {
		return fmt.Errorf("apply rollback ruleset: %w", err)
	}
	return m.store.SaveFirewallState(ctx, *state)
}

// startRollbackTimerLocked arms the in-process rollback timer.
// Caller must hold m.mu.
func (m *Manager) startRollbackTimerLocked(deadline time.Time) {
	m.cancelTimerLocked()
	delay := time.Until(deadline)
	if delay <= 0 {
		delay = time.Millisecond
	}
	m.timer = time.AfterFunc(delay, func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := m.reconcile(ctx); err != nil {
			m.logger.Error("firewall rollback", "error", err)
		}
	})
}

// cancelTimerLocked stops a running rollback timer. Caller must hold m.mu.
func (m *Manager) cancelTimerLocked() {
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
}

// buildInput loads knock ports (generating them on first use) and fills
// the renderer input. Caller must hold m.mu.
func (m *Manager) buildInput(ctx context.Context, state *model.FirewallState) (Input, error) {
	knock, err := m.ensureKnockPorts()
	if err != nil {
		return Input{}, err
	}
	return m.input(ctx, *state, knock)
}

// ensureKnockPorts loads the knock ports file or creates it.
// Caller must hold m.mu.
func (m *Manager) ensureKnockPorts() (KnockPorts, error) {
	if ports, err := m.loadKnockPorts(); err == nil {
		return ports, nil
	} else if !os.IsNotExist(err) {
		// Corrupt file: regenerate rather than fail closed forever.
		m.logger.Warn("knock ports file unreadable; regenerating", "error", err)
	}
	wg, err := m.store.GetWireGuardConfig(context.Background())
	if err != nil {
		return KnockPorts{}, fmt.Errorf("read wireguard config: %w", err)
	}
	ports, err := GenerateKnockPorts(wg.ListenPort)
	if err != nil {
		return KnockPorts{}, err
	}
	if err := m.saveKnockPorts(ports); err != nil {
		return KnockPorts{}, err
	}
	m.logger.Info("generated knock ports")
	return ports, nil
}

func (m *Manager) knockPortsPath() string {
	return filepath.Join(m.dataDir, "secrets", knockFileName)
}

func (m *Manager) knockPortsExist() bool {
	_, err := os.Stat(m.knockPortsPath())
	return err == nil
}

func (m *Manager) loadKnockPorts() (KnockPorts, error) {
	data, err := os.ReadFile(m.knockPortsPath())
	if err != nil {
		return KnockPorts{}, err
	}
	var stored struct {
		Ports KnockPorts `json:"ports"`
	}
	if err := json.Unmarshal(data, &stored); err != nil {
		return KnockPorts{}, fmt.Errorf("decode knock ports: %w", err)
	}
	if stored.Ports[0] == 0 || stored.Ports[1] == 0 || stored.Ports[2] == 0 {
		return KnockPorts{}, fmt.Errorf("knock ports file is incomplete")
	}
	return stored.Ports, nil
}

func (m *Manager) saveKnockPorts(ports KnockPorts) error {
	if err := os.MkdirAll(filepath.Dir(m.knockPortsPath()), 0o700); err != nil {
		return fmt.Errorf("create secrets directory: %w", err)
	}
	data, err := json.MarshalIndent(struct {
		Ports KnockPorts `json:"ports"`
	}{Ports: ports}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(m.knockPortsPath(), data, 0o600); err != nil {
		return fmt.Errorf("write knock ports: %w", err)
	}
	return nil
}

// KnockPortsForCLI prints the stored knock ports for the administrator.
// Root access to the secrets file is the gate; the API never exposes them.
func (m *Manager) KnockPortsForCLI() (KnockPorts, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ports, err := m.loadKnockPorts()
	if err != nil {
		return KnockPorts{}, fmt.Errorf("knock ports are not configured yet (apply a firewall mode first): %w", err)
	}
	return ports, nil
}

// statusLocked builds the status view. Caller must hold m.mu.
func (m *Manager) statusLocked(ctx context.Context, state model.FirewallState) (Status, error) {
	return m.statusFromState(ctx, state), nil
}

// SanitizeModeList is a helper for API docs/messages.
func ModeList() string {
	return strings.Join([]string{string(ModeLocal), string(ModeVPN), string(ModePublic)}, ", ")
}
