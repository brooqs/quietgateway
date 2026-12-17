package sqlite

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/store"
	"github.com/brooqs/quietgateway/internal/wireguard"
)

func openWireGuardTestStore(t *testing.T) *DB {
	t.Helper()
	ctx := context.Background()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate database: %v", err)
	}
	return db
}

func TestWireGuardConfigDefaultsAndUpsert(t *testing.T) {
	db := openWireGuardTestStore(t)
	ctx := context.Background()

	cfg, err := db.GetWireGuardConfig(ctx)
	if err != nil {
		t.Fatalf("get config before save: %v", err)
	}
	if cfg.InterfaceName != "quietgateway0" || cfg.SubnetCIDR != "10.253.0.0/24" || cfg.MTU != 1420 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.Enabled {
		t.Fatal("config must default to disabled")
	}
	low, high := wireguard.ListenPortBand()
	if cfg.ListenPort < low || cfg.ListenPort > high {
		t.Fatalf("default listen port %d must be inside non-ephemeral band %d-%d", cfg.ListenPort, low, high)
	}
	if err := wireguard.ValidateListenPort(cfg.ListenPort); err != nil {
		t.Fatalf("default listen port invalid: %v", err)
	}
	reloaded, err := db.GetWireGuardConfig(ctx)
	if err != nil {
		t.Fatalf("get config again: %v", err)
	}
	if reloaded.ListenPort != cfg.ListenPort {
		t.Fatalf("generated listen port must stay stable: first=%d second=%d", cfg.ListenPort, reloaded.ListenPort)
	}

	cfg.Enabled = true
	cfg.ListenPort = 21820
	cfg.EndpointHost = "vpn.example.com"
	cfg.DNS = "10.253.0.1"
	cfg.PublicKey = "server-public-key"
	cfg.AllowedNetworks = []string{"192.168.1.0/24", "10.0.0.0/8"}
	if err := db.SaveWireGuardConfig(ctx, cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}

	saved, err := db.GetWireGuardConfig(ctx)
	if err != nil {
		t.Fatalf("get config after save: %v", err)
	}
	if !saved.Enabled || saved.ListenPort != 21820 || saved.EndpointHost != "vpn.example.com" {
		t.Fatalf("saved config mismatch: %+v", saved)
	}
	if len(saved.AllowedNetworks) != 2 || saved.AllowedNetworks[0] != "192.168.1.0/24" {
		t.Fatalf("allowed networks mismatch: %v", saved.AllowedNetworks)
	}
	if saved.UpdatedAt.IsZero() || saved.CreatedAt.IsZero() {
		t.Fatal("timestamps must be set after save")
	}

	// A second save must update, not duplicate.
	saved.AllowedNetworks = []string{"10.0.0.0/8"}
	saved.Enabled = false
	if err := db.SaveWireGuardConfig(ctx, saved); err != nil {
		t.Fatalf("second save: %v", err)
	}
	again, err := db.GetWireGuardConfig(ctx)
	if err != nil {
		t.Fatalf("get config after second save: %v", err)
	}
	if again.Enabled || len(again.AllowedNetworks) != 1 {
		t.Fatalf("second save did not update: %+v", again)
	}
}

func TestFirewallStateRoundtrip(t *testing.T) {
	db := openWireGuardTestStore(t)
	ctx := context.Background()

	state, err := db.GetFirewallState(ctx)
	if err != nil {
		t.Fatalf("get defaults: %v", err)
	}
	if state.Mode != "local" || state.SSHPort != 22 {
		t.Fatalf("unexpected defaults: %+v", state)
	}

	deadline := time.Now().UTC().Add(5 * time.Minute)
	state.Mode = "vpn"
	state.SecurePending = true
	state.PendingDeadline = &deadline
	state.AllowedNetworks = []string{"172.16.128.0/24", "fd00::/8"}
	state.AllowedInterfaces = []string{"ens18", "tailscale0"}
	state.NATInterface = "ppp0"
	if err := db.SaveFirewallState(ctx, state); err != nil {
		t.Fatalf("save state: %v", err)
	}

	saved, err := db.GetFirewallState(ctx)
	if err != nil {
		t.Fatalf("get saved: %v", err)
	}
	if saved.Mode != "vpn" || !saved.SecurePending || saved.PendingDeadline == nil {
		t.Fatalf("saved state mismatch: %+v", saved)
	}
	if len(saved.AllowedNetworks) != 2 || saved.AllowedNetworks[0] != "172.16.128.0/24" {
		t.Fatalf("allowed networks mismatch: %v", saved.AllowedNetworks)
	}
	if len(saved.AllowedInterfaces) != 2 || saved.NATInterface != "ppp0" {
		t.Fatalf("allowances mismatch: %+v", saved)
	}

	saved.SecurePending = false
	saved.PendingDeadline = nil
	saved.AllowedNetworks = nil
	if err := db.SaveFirewallState(ctx, saved); err != nil {
		t.Fatalf("clear state: %v", err)
	}
	cleared, err := db.GetFirewallState(ctx)
	if err != nil {
		t.Fatalf("get cleared: %v", err)
	}
	if cleared.SecurePending || cleared.PendingDeadline != nil || len(cleared.AllowedNetworks) != 0 {
		t.Fatalf("clear mismatch: %+v", cleared)
	}
}

func TestWANConfigRoundtrip(t *testing.T) {
	db := openWireGuardTestStore(t)
	ctx := context.Background()

	cfg, err := db.GetWANConfig(ctx)
	if err != nil {
		t.Fatalf("get defaults: %v", err)
	}
	if cfg.PPPInterface != "ppp0" || cfg.MTU != 1492 || !cfg.DefaultRoute || cfg.Enabled {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	cfg.Enabled = true
	cfg.EthernetInterface = "ens19"
	cfg.Username = "user@isp"
	cfg.MTU = 1492
	cfg.DefaultRoute = true
	cfg.ServiceName = "svc"
	if err := db.SaveWANConfig(ctx, cfg); err != nil {
		t.Fatalf("save: %v", err)
	}
	saved, err := db.GetWANConfig(ctx)
	if err != nil {
		t.Fatalf("get saved: %v", err)
	}
	if !saved.Enabled || saved.EthernetInterface != "ens19" || saved.Username != "user@isp" || saved.ServiceName != "svc" {
		t.Fatalf("saved mismatch: %+v", saved)
	}
	if saved.CreatedAt.IsZero() || saved.UpdatedAt.IsZero() {
		t.Fatal("timestamps must be set")
	}
}

func TestWireGuardPeerLifecycle(t *testing.T) {
	db := openWireGuardTestStore(t)
	ctx := context.Background()

	peer, err := db.CreateWireGuardPeer(ctx, model.WireGuardPeer{
		Name:      "laptop",
		Note:      "work laptop",
		Address:   "10.253.0.2",
		PublicKey: "peer-pub-1",
		Enabled:   true,
	})
	if err != nil {
		t.Fatalf("create peer: %v", err)
	}
	if peer.ID == 0 || peer.Address != "10.253.0.2" || !peer.Enabled {
		t.Fatalf("created peer mismatch: %+v", peer)
	}

	second, err := db.CreateWireGuardPeer(ctx, model.WireGuardPeer{
		Name:      "phone",
		Address:   "10.253.0.3",
		PublicKey: "peer-pub-2",
		Enabled:   true,
	})
	if err != nil {
		t.Fatalf("create second peer: %v", err)
	}

	peers, err := db.ListWireGuardPeers(ctx)
	if err != nil {
		t.Fatalf("list peers: %v", err)
	}
	if len(peers) != 2 || peers[0].Name != "laptop" || peers[1].Name != "phone" {
		t.Fatalf("peer list mismatch: %+v", peers)
	}

	byID, err := db.WireGuardPeerByID(ctx, peer.ID)
	if err != nil {
		t.Fatalf("get peer by id: %v", err)
	}
	if byID.Name != "laptop" {
		t.Fatalf("peer by id mismatch: %+v", byID)
	}

	// Unique address conflict.
	if _, err := db.CreateWireGuardPeer(ctx, model.WireGuardPeer{
		Name: "clash", Address: "10.253.0.2", PublicKey: "peer-pub-3", Enabled: true,
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected address conflict, got %v", err)
	}
	// Unique public key conflict.
	if _, err := db.CreateWireGuardPeer(ctx, model.WireGuardPeer{
		Name: "clash", Address: "10.253.0.4", PublicKey: "peer-pub-1", Enabled: true,
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected public key conflict, got %v", err)
	}

	// Update metadata and runtime status.
	now := time.Now().UTC()
	byID.Name = "laptop renamed"
	byID.Note = ""
	byID.Enabled = false
	byID.LastHandshake = &now
	byID.RxBytes = 1024
	byID.TxBytes = 2048
	if err := db.UpdateWireGuardPeer(ctx, byID); err != nil {
		t.Fatalf("update peer: %v", err)
	}
	updated, err := db.WireGuardPeerByID(ctx, peer.ID)
	if err != nil {
		t.Fatalf("get updated peer: %v", err)
	}
	if updated.Name != "laptop renamed" || updated.Enabled {
		t.Fatalf("update mismatch: %+v", updated)
	}
	if updated.LastHandshake == nil || updated.LastHandshake.IsZero() || updated.RxBytes != 1024 || updated.TxBytes != 2048 {
		t.Fatalf("runtime status mismatch: %+v", updated)
	}

	// Update conflict on address.
	second.Address = "10.253.0.2"
	if err := db.UpdateWireGuardPeer(ctx, second); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected update conflict, got %v", err)
	}

	// Delete.
	if err := db.DeleteWireGuardPeer(ctx, peer.ID); err != nil {
		t.Fatalf("delete peer: %v", err)
	}
	if _, err := db.WireGuardPeerByID(ctx, peer.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected not found after delete, got %v", err)
	}
	if err := db.DeleteWireGuardPeer(ctx, peer.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected not found on double delete, got %v", err)
	}
	if _, err := db.WireGuardPeerByID(ctx, 999); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected not found for unknown id, got %v", err)
	}
}
