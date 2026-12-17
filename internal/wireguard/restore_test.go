package wireguard_test

import (
	"context"
	"testing"

	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/store/sqlite"
	"github.com/brooqs/quietgateway/internal/wireguard"
)

func TestRestoreOnBootAppliesEnabledConfig(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	db, err := sqlite.Open(dataDir)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	backend := wireguard.NewFakeBackend()
	service := wireguard.NewService(db, backend, dataDir, nil)

	cfg := model.WireGuardConfig{
		InterfaceName: wireguard.DefaultInterfaceName,
		ListenPort:    21820,
		SubnetCIDR:    wireguard.DefaultSubnet,
		MTU:           wireguard.DefaultMTU,
		Enabled:       false,
	}
	saved, err := service.SaveConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("save config: %v", err)
	}
	// Simulate a host that enabled WireGuard before rebooting.
	saved.Enabled = true
	if err := db.SaveWireGuardConfig(ctx, saved); err != nil {
		t.Fatalf("enable config: %v", err)
	}

	service.RestoreOnBoot(ctx)
	applied, _, lastCfg, privateKey, _ := backend.Snapshot()
	if applied != 1 {
		t.Fatalf("expected one apply on boot restore, got %d", applied)
	}
	if lastCfg == nil || lastCfg.InterfaceName != wireguard.DefaultInterfaceName || lastCfg.ListenPort != 21820 {
		t.Fatalf("restored config mismatch: %+v", lastCfg)
	}
	if privateKey == "" {
		t.Fatal("boot restore must use the stored server private key")
	}
}

func TestRestoreOnBootSkipsDisabledConfig(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	db, err := sqlite.Open(dataDir)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	backend := wireguard.NewFakeBackend()
	service := wireguard.NewService(db, backend, dataDir, nil)
	service.RestoreOnBoot(ctx)
	if applied, _, _, _, _ := backend.Snapshot(); applied != 0 {
		t.Fatalf("disabled config must not be restored, applied=%d", applied)
	}
}
