package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/store"
	"github.com/brooqs/quietgateway/internal/wireguard"
)

// DefaultWireGuardConfig returns the built-in server defaults used when
// no configuration row exists yet, including a random non-ephemeral listen
// port. Callers that persist the result should store the generated port so
// it stays stable across restarts.
func DefaultWireGuardConfig() (model.WireGuardConfig, error) {
	port, err := wireguard.GenerateListenPort()
	if err != nil {
		return model.WireGuardConfig{}, fmt.Errorf("generate wireguard listen port: %w", err)
	}
	return model.WireGuardConfig{
		Enabled:       false,
		InterfaceName: wireguard.DefaultInterfaceName,
		ListenPort:    port,
		SubnetCIDR:    wireguard.DefaultSubnet,
		MTU:           wireguard.DefaultMTU,
	}, nil
}

// GetWireGuardConfig returns the singleton server configuration. When the
// row does not exist yet, the built-in defaults are returned.
func (db *DB) GetWireGuardConfig(ctx context.Context) (model.WireGuardConfig, error) {
	const query = `
SELECT enabled, interface_name, listen_port, subnet_cidr, mtu, dns,
       endpoint_host, allowed_networks_json, public_key, private_key_path,
       created_at, updated_at
FROM wireguard_config WHERE id = 1`

	var cfg model.WireGuardConfig
	var enabled int
	var allowedNetworks string
	var createdAt, updatedAt string
	var privateKeyPath string
	err := db.db.QueryRowContext(ctx, query).Scan(
		&enabled, &cfg.InterfaceName, &cfg.ListenPort, &cfg.SubnetCIDR,
		&cfg.MTU, &cfg.DNS, &cfg.EndpointHost, &allowedNetworks,
		&cfg.PublicKey, &privateKeyPath, &createdAt, &updatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		cfg, err := DefaultWireGuardConfig()
		if err != nil {
			return model.WireGuardConfig{}, err
		}
		if err := db.SaveWireGuardConfig(ctx, cfg); err != nil {
			return model.WireGuardConfig{}, fmt.Errorf("persist default wireguard config: %w", err)
		}
		return cfg, nil
	}
	if err != nil {
		return model.WireGuardConfig{}, fmt.Errorf("get wireguard config: %w", err)
	}
	cfg.Enabled = enabled == 1
	cfg.AllowedNetworks, err = decodeAllowedNetworks(allowedNetworks)
	if err != nil {
		return model.WireGuardConfig{}, fmt.Errorf("decode wireguard allowed networks: %w", err)
	}
	cfg.PrivateKeyPath = privateKeyPath
	cfg.CreatedAt = parseSQLiteTime(createdAt)
	cfg.UpdatedAt = parseSQLiteTime(updatedAt)
	// Legacy rows written before random port selection existed may carry 0;
	// assign and persist a random port so the form and validation stay usable.
	if cfg.ListenPort == 0 {
		port, err := wireguard.GenerateListenPort()
		if err != nil {
			return model.WireGuardConfig{}, err
		}
		cfg.ListenPort = port
		if err := db.SaveWireGuardConfig(ctx, cfg); err != nil {
			return model.WireGuardConfig{}, fmt.Errorf("persist generated wireguard listen port: %w", err)
		}
	}
	return cfg, nil
}

// SaveWireGuardConfig upserts the singleton server configuration.
func (db *DB) SaveWireGuardConfig(ctx context.Context, cfg model.WireGuardConfig) error {
	allowedNetworks, err := json.Marshal(cfg.AllowedNetworks)
	if err != nil {
		return fmt.Errorf("encode wireguard allowed networks: %w", err)
	}
	if cfg.AllowedNetworks == nil {
		allowedNetworks = []byte("[]")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = db.db.ExecContext(ctx, `
INSERT INTO wireguard_config (
    id, enabled, interface_name, listen_port, subnet_cidr, mtu, dns,
    endpoint_host, allowed_networks_json, public_key, private_key_path,
    created_at, updated_at
) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    enabled = excluded.enabled,
    interface_name = excluded.interface_name,
    listen_port = excluded.listen_port,
    subnet_cidr = excluded.subnet_cidr,
    mtu = excluded.mtu,
    dns = excluded.dns,
    endpoint_host = excluded.endpoint_host,
    allowed_networks_json = excluded.allowed_networks_json,
    public_key = excluded.public_key,
    private_key_path = excluded.private_key_path,
    updated_at = excluded.updated_at`,
		boolToInt(cfg.Enabled), cfg.InterfaceName, cfg.ListenPort,
		cfg.SubnetCIDR, cfg.MTU, cfg.DNS, cfg.EndpointHost,
		string(allowedNetworks), cfg.PublicKey, cfg.PrivateKeyPath, now, now)
	if err != nil {
		return fmt.Errorf("save wireguard config: %w", err)
	}
	return nil
}

// ListWireGuardPeers returns every peer ordered by creation.
func (db *DB) ListWireGuardPeers(ctx context.Context) ([]model.WireGuardPeer, error) {
	const query = `
SELECT id, name, note, address, public_key, enabled, last_handshake,
       rx_bytes, tx_bytes, created_at, updated_at
FROM wireguard_peers ORDER BY id ASC`

	rows, err := db.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list wireguard peers: %w", err)
	}
	defer rows.Close()

	peers := make([]model.WireGuardPeer, 0)
	for rows.Next() {
		peer, err := scanWireGuardPeer(rows)
		if err != nil {
			return nil, fmt.Errorf("scan wireguard peer: %w", err)
		}
		peers = append(peers, peer)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate wireguard peers: %w", err)
	}
	return peers, nil
}

// WireGuardPeerByID returns a single peer.
func (db *DB) WireGuardPeerByID(ctx context.Context, id int64) (model.WireGuardPeer, error) {
	const query = `
SELECT id, name, note, address, public_key, enabled, last_handshake,
       rx_bytes, tx_bytes, created_at, updated_at
FROM wireguard_peers WHERE id = ?`

	row := db.db.QueryRowContext(ctx, query, id)
	peer, err := scanWireGuardPeer(row)
	if errors.Is(err, sql.ErrNoRows) {
		return model.WireGuardPeer{}, store.ErrNotFound
	}
	if err != nil {
		return model.WireGuardPeer{}, fmt.Errorf("get wireguard peer: %w", err)
	}
	return peer, nil
}

// CreateWireGuardPeer inserts a new peer.
func (db *DB) CreateWireGuardPeer(ctx context.Context, peer model.WireGuardPeer) (model.WireGuardPeer, error) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	result, err := db.db.ExecContext(ctx, `
INSERT INTO wireguard_peers (
    name, note, address, public_key, enabled, last_handshake,
    rx_bytes, tx_bytes, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, '', 0, 0, ?, ?)`,
		strings.TrimSpace(peer.Name), peer.Note, peer.Address,
		peer.PublicKey, boolToInt(peer.Enabled), now, now)
	if err != nil {
		if isUniqueViolation(err) {
			return model.WireGuardPeer{}, store.ErrConflict
		}
		return model.WireGuardPeer{}, fmt.Errorf("create wireguard peer: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return model.WireGuardPeer{}, fmt.Errorf("wireguard peer id: %w", err)
	}
	return db.WireGuardPeerByID(ctx, id)
}

// UpdateWireGuardPeer updates peer metadata, enabled state, and address.
func (db *DB) UpdateWireGuardPeer(ctx context.Context, peer model.WireGuardPeer) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	result, err := db.db.ExecContext(ctx, `
UPDATE wireguard_peers SET
    name = ?, note = ?, address = ?, public_key = ?, enabled = ?,
    last_handshake = ?, rx_bytes = ?, tx_bytes = ?, updated_at = ?
WHERE id = ?`,
		strings.TrimSpace(peer.Name), peer.Note, peer.Address,
		peer.PublicKey, boolToInt(peer.Enabled), formatSQLiteOptionalTime(peer.LastHandshake),
		peer.RxBytes, peer.TxBytes, now, peer.ID)
	if err != nil {
		if isUniqueViolation(err) {
			return store.ErrConflict
		}
		return fmt.Errorf("update wireguard peer: %w", err)
	}
	if rows, err := result.RowsAffected(); err == nil && rows == 0 {
		return store.ErrNotFound
	}
	return nil
}

// DeleteWireGuardPeer removes a peer.
func (db *DB) DeleteWireGuardPeer(ctx context.Context, id int64) error {
	result, err := db.db.ExecContext(ctx, `DELETE FROM wireguard_peers WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete wireguard peer: %w", err)
	}
	if rows, err := result.RowsAffected(); err == nil && rows == 0 {
		return store.ErrNotFound
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanWireGuardPeer(row rowScanner) (model.WireGuardPeer, error) {
	var peer model.WireGuardPeer
	var enabled int
	var lastHandshake, createdAt, updatedAt string
	err := row.Scan(
		&peer.ID, &peer.Name, &peer.Note, &peer.Address, &peer.PublicKey,
		&enabled, &lastHandshake, &peer.RxBytes, &peer.TxBytes,
		&createdAt, &updatedAt,
	)
	if err != nil {
		return model.WireGuardPeer{}, err
	}
	peer.Enabled = enabled == 1
	if lastHandshake != "" {
		parsed := parseSQLiteTime(lastHandshake)
		peer.LastHandshake = &parsed
	}
	peer.CreatedAt = parseSQLiteTime(createdAt)
	peer.UpdatedAt = parseSQLiteTime(updatedAt)
	return peer, nil
}

func decodeAllowedNetworks(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return []string{}, nil
	}
	networks := []string{}
	if err := json.Unmarshal([]byte(raw), &networks); err != nil {
		return nil, err
	}
	if networks == nil {
		networks = []string{}
	}
	return networks, nil
}

func formatSQLiteOptionalTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parseSQLiteTime(value string) time.Time {
	if value == "" {
		return time.Time{}
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}
	}
	return parsed
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
