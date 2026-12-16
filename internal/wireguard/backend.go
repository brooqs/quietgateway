// Package wireguard implements the VPN-first private gateway core: key
// handling, server configuration validation, peer address allocation,
// client configuration rendering, and a pluggable interface backend.
//
// Only Linux is supported at runtime; every other platform gets the fake
// backend, which keeps the logic testable and lets the UI degrade
// gracefully with a clear "unsupported platform" state.
package wireguard

import (
	"context"
	"sync"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
)

// PeerStatus is live runtime information for one peer, read from the
// kernel interface.
type PeerStatus struct {
	PublicKey     string
	LastHandshake *time.Time
	RxBytes       int64
	TxBytes       int64
}

// Backend applies a server configuration to the platform's WireGuard
// implementation and reports live peer status. Implementations must never
// shell out with user-controlled arguments.
type Backend interface {
	// Available returns a non-nil error when the platform cannot host a
	// WireGuard interface.
	Available() error
	// Apply atomically replaces the interface configuration with the
	// given server settings and enabled peers.
	Apply(ctx context.Context, cfg model.WireGuardConfig, privateKey string, peers []model.WireGuardPeer) error
	// Down removes the interface.
	Down(ctx context.Context, cfg model.WireGuardConfig) error
	// Status reports handshake and transfer counters per public key.
	Status(ctx context.Context, cfg model.WireGuardConfig) ([]PeerStatus, error)
}

// FakeBackend is an in-memory Backend used for tests and unsupported
// platforms.
type FakeBackend struct {
	mu           sync.Mutex
	applied      int
	down         int
	lastCfg      *model.WireGuardConfig
	lastKey      string
	lastPeers    []model.WireGuardPeer
	status       []PeerStatus
	availableErr error
	applyErr     error
}

// NewFakeBackend returns a backend that records Apply/Down calls and
// serves canned status output.
func NewFakeBackend() *FakeBackend {
	return &FakeBackend{}
}

// SetAvailable controls what Available reports.
func (f *FakeBackend) SetAvailable(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.availableErr = err
}

// SetApplyError makes Apply fail with the given error until cleared.
func (f *FakeBackend) SetApplyError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applyErr = err
}

// SetStatus replaces the canned peer status.
func (f *FakeBackend) SetStatus(status []PeerStatus) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = status
}

// Available implements Backend.
func (f *FakeBackend) Available() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.availableErr
}

// Apply implements Backend.
func (f *FakeBackend) Apply(ctx context.Context, cfg model.WireGuardConfig, privateKey string, peers []model.WireGuardPeer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.applyErr != nil {
		return f.applyErr
	}
	f.applied++
	cfgCopy := cfg
	f.lastCfg = &cfgCopy
	f.lastKey = privateKey
	f.lastPeers = append([]model.WireGuardPeer(nil), peers...)
	return nil
}

// Down implements Backend.
func (f *FakeBackend) Down(ctx context.Context, cfg model.WireGuardConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down++
	return nil
}

// Status implements Backend.
func (f *FakeBackend) Status(ctx context.Context, cfg model.WireGuardConfig) ([]PeerStatus, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]PeerStatus(nil), f.status...), nil
}

// Snapshot exposes recorded calls for assertions.
func (f *FakeBackend) Snapshot() (applied, down int, cfg *model.WireGuardConfig, privateKey string, peers []model.WireGuardPeer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.applied, f.down, f.lastCfg, f.lastKey, append([]model.WireGuardPeer(nil), f.lastPeers...)
}

// PlatformBackend returns the backend for the current platform. The real
// Linux netlink backend lands with the platform integration commit; until
// then every platform uses the fake backend so the service stays safe.
func PlatformBackend() (Backend, error) {
	return NewFakeBackend(), nil
}

var _ Backend = (*FakeBackend)(nil)

// enabledPeers filters a peer list to enabled entries, keeping the order.
func enabledPeers(peers []model.WireGuardPeer) []model.WireGuardPeer {
	enabled := make([]model.WireGuardPeer, 0, len(peers))
	for _, peer := range peers {
		if peer.Enabled {
			enabled = append(enabled, peer)
		}
	}
	return enabled
}
