package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
)

// DefaultWANConfig returns the built-in PPPoE defaults used when no row
// exists yet.
func DefaultWANConfig() model.WANConfig {
	return model.WANConfig{
		PPPInterface: "ppp0",
		MTU:          1492,
		DefaultRoute: true,
	}
}

// GetWANConfig returns the singleton WAN configuration.
func (db *DB) GetWANConfig(ctx context.Context) (model.WANConfig, error) {
	const query = `
SELECT enabled, ethernet_iface, ppp_iface, username, mtu, default_route,
       service_name, created_at, updated_at
FROM wan_config WHERE id = 1`

	var cfg model.WANConfig
	var enabled, defaultRoute int
	var createdAt, updatedAt string
	err := db.db.QueryRowContext(ctx, query).Scan(
		&enabled, &cfg.EthernetInterface, &cfg.PPPInterface, &cfg.Username,
		&cfg.MTU, &defaultRoute, &cfg.ServiceName, &createdAt, &updatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultWANConfig(), nil
	}
	if err != nil {
		return model.WANConfig{}, fmt.Errorf("get wan config: %w", err)
	}
	cfg.Enabled = enabled == 1
	cfg.DefaultRoute = defaultRoute == 1
	cfg.CreatedAt = parseSQLiteTime(createdAt)
	cfg.UpdatedAt = parseSQLiteTime(updatedAt)
	return cfg, nil
}

// SaveWANConfig upserts the singleton WAN configuration.
func (db *DB) SaveWANConfig(ctx context.Context, cfg model.WANConfig) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := db.db.ExecContext(ctx, `
INSERT INTO wan_config (
    id, enabled, ethernet_iface, ppp_iface, username, mtu, default_route,
    service_name, created_at, updated_at
) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    enabled = excluded.enabled,
    ethernet_iface = excluded.ethernet_iface,
    ppp_iface = excluded.ppp_iface,
    username = excluded.username,
    mtu = excluded.mtu,
    default_route = excluded.default_route,
    service_name = excluded.service_name,
    updated_at = excluded.updated_at`,
		boolToInt(cfg.Enabled), cfg.EthernetInterface, cfg.PPPInterface,
		cfg.Username, cfg.MTU, boolToInt(cfg.DefaultRoute), cfg.ServiceName,
		now, now)
	if err != nil {
		return fmt.Errorf("save wan config: %w", err)
	}
	return nil
}
