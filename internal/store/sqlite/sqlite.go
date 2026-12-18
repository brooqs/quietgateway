package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/brooqs/quietgateway/internal/accesslist"
	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/password"
	"github.com/brooqs/quietgateway/internal/store"
	_ "modernc.org/sqlite"
)

// DB is a SQLite-backed implementation of store.Store.
type DB struct {
	db      *sql.DB
	dataDir string
}

// Open opens or creates a SQLite database in dataDir.
func Open(dataDir string) (*DB, error) {
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	if err := os.Chmod(dataDir, 0o750); err != nil {
		return nil, fmt.Errorf("restrict data directory permissions: %w", err)
	}

	absoluteDir, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, fmt.Errorf("resolve data directory: %w", err)
	}
	path := filepath.Join(absoluteDir, "quietgateway.db")
	dsn, err := sqliteDSN(path)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}

	// SQLite performs best with a small, predictable connection pool. This
	// also avoids transient lock errors while writes and reads overlap.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(time.Hour)

	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping sqlite database: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		db.Close()
		return nil, fmt.Errorf("restrict database permissions: %w", err)
	}

	return &DB{db: db, dataDir: absoluteDir}, nil
}

func sqliteDSN(path string) (string, error) {
	slashPath := filepath.ToSlash(path)
	if runtime.GOOS == "windows" && !strings.HasPrefix(slashPath, "/") {
		slashPath = "/" + slashPath
	}
	uri := url.URL{Scheme: "file", Path: slashPath}
	query := uri.Query()
	query.Add("_pragma", "busy_timeout(5000)")
	query.Add("_pragma", "foreign_keys(1)")
	uri.RawQuery = query.Encode()
	return uri.String(), nil
}

// Migrate creates or updates the database schema.
func (db *DB) Migrate(ctx context.Context) error {
	const schema = `
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    must_change_password INTEGER NOT NULL DEFAULT 1,
    credential_version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_version INTEGER NOT NULL DEFAULT 1,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    domains_json TEXT NOT NULL,
    email TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT 'cloudflare',
    status TEXT NOT NULL DEFAULT 'pending',
    certificate_path TEXT NOT NULL DEFAULT '',
    private_key_path TEXT NOT NULL DEFAULT '',
    not_before TEXT NOT NULL DEFAULT '',
    not_after TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS access_lists (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    satisfy_any INTEGER NOT NULL DEFAULT 0,
    pass_auth INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS access_list_clients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    access_list_id INTEGER NOT NULL REFERENCES access_lists(id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    directive TEXT NOT NULL,
    position INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_access_list_clients_list_id ON access_list_clients(access_list_id);

CREATE TABLE IF NOT EXISTS access_list_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    access_list_id INTEGER NOT NULL REFERENCES access_lists(id) ON DELETE CASCADE,
    username TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    position INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_access_list_users_list_id ON access_list_users(access_list_id);

CREATE TABLE IF NOT EXISTS proxy_hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id INTEGER NOT NULL DEFAULT 0,
    name TEXT NOT NULL,
    forward_scheme TEXT NOT NULL,
    forward_host TEXT NOT NULL,
    forward_port INTEGER NOT NULL,
    websocket_enabled INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    certificate_id INTEGER REFERENCES certificates(id) ON DELETE RESTRICT,
    force_ssl INTEGER NOT NULL DEFAULT 0,
    access_list_id INTEGER REFERENCES access_lists(id) ON DELETE RESTRICT,
    advanced_config TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS edge_nodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    ssh_host TEXT NOT NULL DEFAULT '',
    ssh_port INTEGER NOT NULL DEFAULT 0,
    ssh_user TEXT NOT NULL DEFAULT '',
    ssh_host_key TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT '',
    last_seen_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS proxy_host_domains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proxy_host_id INTEGER NOT NULL REFERENCES proxy_hosts(id) ON DELETE CASCADE,
    domain TEXT NOT NULL UNIQUE COLLATE NOCASE
);
CREATE INDEX IF NOT EXISTS idx_proxy_host_domains_host_id ON proxy_host_domains(proxy_host_id);

CREATE TABLE IF NOT EXISTS proxy_host_headers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proxy_host_id INTEGER NOT NULL REFERENCES proxy_hosts(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    value TEXT NOT NULL,
    position INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_proxy_host_headers_host_id ON proxy_host_headers(proxy_host_id);

CREATE TABLE IF NOT EXISTS wireguard_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 0,
    interface_name TEXT NOT NULL DEFAULT 'quietgateway0',
    listen_port INTEGER NOT NULL DEFAULT 0,
    subnet_cidr TEXT NOT NULL DEFAULT '',
    mtu INTEGER NOT NULL DEFAULT 1420,
    dns TEXT NOT NULL DEFAULT '',
    endpoint_host TEXT NOT NULL DEFAULT '',
    allowed_networks_json TEXT NOT NULL DEFAULT '[]',
    public_key TEXT NOT NULL DEFAULT '',
    private_key_path TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS wireguard_peers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    address TEXT NOT NULL UNIQUE,
    public_key TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_handshake TEXT NOT NULL DEFAULT '',
    rx_bytes INTEGER NOT NULL DEFAULT 0,
    tx_bytes INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS firewall_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    mode TEXT NOT NULL DEFAULT 'local',
    secure_pending INTEGER NOT NULL DEFAULT 0,
    pending_deadline TEXT NOT NULL DEFAULT '',
    ssh_port INTEGER NOT NULL DEFAULT 22,
    allow_networks_json TEXT NOT NULL DEFAULT '[]',
    allow_interfaces_json TEXT NOT NULL DEFAULT '[]',
    nat_interface TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS wan_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 0,
    ethernet_iface TEXT NOT NULL DEFAULT '',
    ppp_iface TEXT NOT NULL DEFAULT 'ppp0',
    username TEXT NOT NULL DEFAULT '',
    mtu INTEGER NOT NULL DEFAULT 1492,
    default_route INTEGER NOT NULL DEFAULT 1,
    service_name TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS metric_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_type TEXT NOT NULL,
    entity_id INTEGER NOT NULL DEFAULT 0,
    sampled_at TEXT NOT NULL,
    sampled_unix_ms INTEGER NOT NULL,
    online INTEGER NOT NULL DEFAULT 1,
    load1 REAL NOT NULL DEFAULT 0,
    cpu_count INTEGER NOT NULL DEFAULT 0,
    memory_used INTEGER NOT NULL DEFAULT 0,
    memory_total INTEGER NOT NULL DEFAULT 0,
    disk_used INTEGER NOT NULL DEFAULT 0,
    disk_total INTEGER NOT NULL DEFAULT 0,
    uptime_seconds INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_metric_samples_entity_time
    ON metric_samples(entity_type, entity_id, sampled_unix_ms);
CREATE INDEX IF NOT EXISTS idx_metric_samples_unix_ms ON metric_samples(sampled_unix_ms);
`

	if _, err := db.db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("apply database schema: %w", err)
	}
	if err := db.ensureColumn(ctx, "users", "must_change_password", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return fmt.Errorf("migrate users table: %w", err)
	}
	if err := db.ensureColumn(ctx, "users", "credential_version", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return fmt.Errorf("migrate users credential version: %w", err)
	}
	if err := db.ensureColumn(ctx, "sessions", "credential_version", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return fmt.Errorf("migrate sessions credential version: %w", err)
	}
	if err := db.ensureColumn(ctx, "proxy_hosts", "advanced_config", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("migrate proxy hosts table: %w", err)
	}
	if err := db.ensureColumn(ctx, "proxy_hosts", "node_id", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate proxy host node: %w", err)
	}
	for _, migration := range []struct{ column, definition string }{
		{"ssh_host", "TEXT NOT NULL DEFAULT ''"},
		{"ssh_port", "INTEGER NOT NULL DEFAULT 0"},
		{"ssh_user", "TEXT NOT NULL DEFAULT ''"},
		{"ssh_host_key", "TEXT NOT NULL DEFAULT ''"},
	} {
		if err := db.ensureColumn(ctx, "edge_nodes", migration.column, migration.definition); err != nil {
			return fmt.Errorf("migrate edge node %s: %w", migration.column, err)
		}
	}
	if err := db.ensureColumn(ctx, "proxy_hosts", "certificate_id", "INTEGER REFERENCES certificates(id) ON DELETE RESTRICT"); err != nil {
		return fmt.Errorf("migrate proxy hosts certificate: %w", err)
	}
	if err := db.ensureColumn(ctx, "proxy_hosts", "force_ssl", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate proxy hosts force ssl: %w", err)
	}
	if err := db.ensureColumn(ctx, "proxy_hosts", "access_list_id", "INTEGER REFERENCES access_lists(id) ON DELETE RESTRICT"); err != nil {
		return fmt.Errorf("migrate proxy hosts access list: %w", err)
	}
	if err := db.ensureColumn(ctx, "firewall_state", "allow_networks_json", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return fmt.Errorf("migrate firewall allow networks: %w", err)
	}
	if err := db.ensureColumn(ctx, "firewall_state", "allow_interfaces_json", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return fmt.Errorf("migrate firewall allow interfaces: %w", err)
	}
	if err := db.ensureColumn(ctx, "firewall_state", "nat_interface", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("migrate firewall nat interface: %w", err)
	}
	return nil
}

func (db *DB) ensureColumn(ctx context.Context, table, column, definition string) error {
	var statement string
	switch {
	case table == "users" && column == "must_change_password" && definition == "INTEGER NOT NULL DEFAULT 1":
		statement = `ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 1`
	case table == "users" && column == "credential_version" && definition == "INTEGER NOT NULL DEFAULT 1":
		statement = `ALTER TABLE users ADD COLUMN credential_version INTEGER NOT NULL DEFAULT 1`
	case table == "sessions" && column == "credential_version" && definition == "INTEGER NOT NULL DEFAULT 1":
		statement = `ALTER TABLE sessions ADD COLUMN credential_version INTEGER NOT NULL DEFAULT 1`
	case table == "proxy_hosts" && column == "advanced_config" && definition == "TEXT NOT NULL DEFAULT ''":
		statement = `ALTER TABLE proxy_hosts ADD COLUMN advanced_config TEXT NOT NULL DEFAULT ''`
	case table == "proxy_hosts" && column == "node_id" && definition == "INTEGER NOT NULL DEFAULT 0":
		statement = `ALTER TABLE proxy_hosts ADD COLUMN node_id INTEGER NOT NULL DEFAULT 0`
	case table == "edge_nodes" && column == "ssh_host" && definition == "TEXT NOT NULL DEFAULT ''":
		statement = `ALTER TABLE edge_nodes ADD COLUMN ssh_host TEXT NOT NULL DEFAULT ''`
	case table == "edge_nodes" && column == "ssh_port" && definition == "INTEGER NOT NULL DEFAULT 0":
		statement = `ALTER TABLE edge_nodes ADD COLUMN ssh_port INTEGER NOT NULL DEFAULT 0`
	case table == "edge_nodes" && column == "ssh_user" && definition == "TEXT NOT NULL DEFAULT ''":
		statement = `ALTER TABLE edge_nodes ADD COLUMN ssh_user TEXT NOT NULL DEFAULT ''`
	case table == "edge_nodes" && column == "ssh_host_key" && definition == "TEXT NOT NULL DEFAULT ''":
		statement = `ALTER TABLE edge_nodes ADD COLUMN ssh_host_key TEXT NOT NULL DEFAULT ''`
	case table == "proxy_hosts" && column == "certificate_id" && definition == "INTEGER REFERENCES certificates(id) ON DELETE RESTRICT":
		statement = `ALTER TABLE proxy_hosts ADD COLUMN certificate_id INTEGER REFERENCES certificates(id) ON DELETE RESTRICT`
	case table == "proxy_hosts" && column == "force_ssl" && definition == "INTEGER NOT NULL DEFAULT 0":
		statement = `ALTER TABLE proxy_hosts ADD COLUMN force_ssl INTEGER NOT NULL DEFAULT 0`
	case table == "proxy_hosts" && column == "access_list_id" && definition == "INTEGER REFERENCES access_lists(id) ON DELETE RESTRICT":
		statement = `ALTER TABLE proxy_hosts ADD COLUMN access_list_id INTEGER REFERENCES access_lists(id) ON DELETE RESTRICT`
	case table == "firewall_state" && column == "allow_networks_json" && definition == "TEXT NOT NULL DEFAULT '[]'":
		statement = `ALTER TABLE firewall_state ADD COLUMN allow_networks_json TEXT NOT NULL DEFAULT '[]'`
	case table == "firewall_state" && column == "allow_interfaces_json" && definition == "TEXT NOT NULL DEFAULT '[]'":
		statement = `ALTER TABLE firewall_state ADD COLUMN allow_interfaces_json TEXT NOT NULL DEFAULT '[]'`
	case table == "firewall_state" && column == "nat_interface" && definition == "TEXT NOT NULL DEFAULT ''":
		statement = `ALTER TABLE firewall_state ADD COLUMN nat_interface TEXT NOT NULL DEFAULT ''`
	default:
		return errors.New("unsupported schema migration")
	}

	rows, err := db.db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return fmt.Errorf("inspect table %s: %w", table, err)
	}
	exists := false
	for rows.Next() {
		var cid int
		var name, columnType string
		var notNull int
		var defaultValue any
		var primaryKey int
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			return fmt.Errorf("scan table metadata: %w", err)
		}
		if name == column {
			exists = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate table metadata: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close table metadata: %w", err)
	}
	if exists {
		return nil
	}

	if _, err := db.db.ExecContext(ctx, statement); err != nil {
		return fmt.Errorf("add column %s.%s: %w", table, column, err)
	}
	return nil
}

// BootstrapAdmin creates the initial administrator if it does not exist.
func (db *DB) BootstrapAdmin(ctx context.Context, email, passwordValue, name string) (bool, error) {
	email = strings.ToLower(strings.TrimSpace(email))

	var existingID int64
	err := db.db.QueryRowContext(ctx, `SELECT id FROM users WHERE email = ?`, email).Scan(&existingID)
	if err == nil {
		return false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("look up administrator: %w", err)
	}

	hash, err := password.Hash(passwordValue)
	if err != nil {
		return false, fmt.Errorf("hash administrator password: %w", err)
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = db.db.ExecContext(ctx, `
INSERT INTO users (email, password_hash, name, must_change_password, created_at, updated_at)
VALUES (?, ?, ?, 1, ?, ?)`, email, hash, name, now, now)
	if err != nil {
		if isUniqueViolation(err) {
			return false, nil
		}
		return false, fmt.Errorf("create administrator: %w", err)
	}
	return true, nil
}

// UserByEmail returns a user by email address.
func (db *DB) UserByEmail(ctx context.Context, email string) (model.User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	row := db.db.QueryRowContext(ctx, `
SELECT id, email, password_hash, name, must_change_password, credential_version, created_at, updated_at
FROM users WHERE email = ?`, email)

	user, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return model.User{}, store.ErrNotFound
	}
	if err != nil {
		return model.User{}, fmt.Errorf("get user by email: %w", err)
	}
	return user, nil
}

// ChangePassword replaces a user's password hash, clears the mandatory
// password-change flag, rotates the credential version, and replaces every
// session with one newly issued token in a single transaction.
func (db *DB) ChangePassword(ctx context.Context, userID int64, passwordHash, currentTokenHash, newTokenHash string, expiresAt time.Time) error {
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin password change transaction: %w", err)
	}
	defer tx.Rollback()

	now := time.Now().UTC()
	var credentialVersion int64
	if err := tx.QueryRowContext(ctx, `SELECT credential_version FROM users WHERE id = ?`, userID).Scan(&credentialVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		return fmt.Errorf("read user credential version: %w", err)
	}

	var sessionVersion int64
	if err := tx.QueryRowContext(ctx, `
SELECT credential_version FROM sessions
WHERE token_hash = ? AND user_id = ? AND julianday(expires_at) > julianday(?)`,
		currentTokenHash, userID, now.Format(time.RFC3339Nano)).Scan(&sessionVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrCredentialsChanged
		}
		return fmt.Errorf("read current session: %w", err)
	}
	if sessionVersion != credentialVersion {
		return store.ErrCredentialsChanged
	}

	if _, err := tx.ExecContext(ctx, `
UPDATE users
SET password_hash = ?, must_change_password = 0, credential_version = credential_version + 1, updated_at = ?
WHERE id = ?`, passwordHash, now.Format(time.RFC3339Nano), userID); err != nil {
		return fmt.Errorf("update user password: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("revoke user sessions after password change: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO sessions (token_hash, user_id, credential_version, expires_at, created_at)
VALUES (?, ?, ?, ?, ?)`,
		newTokenHash, userID, credentialVersion+1, expiresAt.UTC().Format(time.RFC3339Nano), now.Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("rotate user session: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit password change: %w", err)
	}
	return nil
}

// ResetPassword performs an administrative password reset, rotates the
// credential version, and revokes all sessions for the affected user.
func (db *DB) ResetPassword(ctx context.Context, email, passwordHash string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin password reset transaction: %w", err)
	}
	defer tx.Rollback()

	var userID int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM users WHERE email = ?`, email).Scan(&userID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		return fmt.Errorf("find user for password reset: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE users
SET password_hash = ?, must_change_password = 1, credential_version = credential_version + 1, updated_at = ?
WHERE id = ?`, passwordHash, time.Now().UTC().Format(time.RFC3339Nano), userID); err != nil {
		return fmt.Errorf("reset user password: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("revoke user sessions after password reset: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit password reset: %w", err)
	}
	return nil
}

// CreateSession stores only the hash of a session token. The credential
// version is checked in the same transaction so a password reset that races
// with a login cannot create a session using stale credentials.
func (db *DB) CreateSession(ctx context.Context, tokenHash string, userID, expectedCredentialVersion int64, expiresAt time.Time) error {
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin session creation transaction: %w", err)
	}
	defer tx.Rollback()

	var credentialVersion int64
	if err := tx.QueryRowContext(ctx, `SELECT credential_version FROM users WHERE id = ?`, userID).Scan(&credentialVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		return fmt.Errorf("read user credential version: %w", err)
	}
	if credentialVersion != expectedCredentialVersion {
		return store.ErrCredentialsChanged
	}

	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `
DELETE FROM sessions WHERE julianday(expires_at) <= julianday(?)`, now.Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("delete expired sessions: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO sessions (token_hash, user_id, credential_version, expires_at, created_at)
VALUES (?, ?, ?, ?, ?)`, tokenHash, userID, credentialVersion, expiresAt.UTC().Format(time.RFC3339Nano), now.Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit session creation: %w", err)
	}
	return nil
}

// UserBySessionHash resolves a valid session to its user.
func (db *DB) UserBySessionHash(ctx context.Context, tokenHash string) (model.User, error) {
	row := db.db.QueryRowContext(ctx, `
SELECT u.id, u.email, u.password_hash, u.name, u.must_change_password, u.credential_version, u.created_at, u.updated_at
FROM sessions s
JOIN users u ON u.id = s.user_id AND u.credential_version = s.credential_version
WHERE s.token_hash = ? AND julianday(s.expires_at) > julianday(?)`, tokenHash, time.Now().UTC().Format(time.RFC3339Nano))

	user, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return model.User{}, store.ErrNotFound
	}
	if err != nil {
		return model.User{}, fmt.Errorf("resolve session: %w", err)
	}
	return user, nil
}

// DeleteSession removes a session token hash.
func (db *DB) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := db.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	if err != nil {
		return fmt.Errorf("delete session: %w", err)
	}
	return nil
}

// ListProxyHosts returns all proxy hosts, newest first.
func (db *DB) ListProxyHosts(ctx context.Context) ([]model.ProxyHost, error) {
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin proxy host list transaction: %w", err)
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `
SELECT h.id, h.node_id, h.name, h.forward_scheme, h.forward_host, h.forward_port,
       h.websocket_enabled, h.enabled, h.certificate_id, h.force_ssl, h.access_list_id,
       COALESCE(c.certificate_path, ''), COALESCE(c.private_key_path, ''),
       h.advanced_config, h.created_at, h.updated_at
FROM proxy_hosts h
LEFT JOIN certificates c ON c.id = h.certificate_id
ORDER BY h.id DESC`)
	if err != nil {
		return nil, fmt.Errorf("list proxy hosts: %w", err)
	}

	hosts := make([]model.ProxyHost, 0)
	for rows.Next() {
		host, err := scanProxyHost(rows)
		if err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan proxy host: %w", err)
		}
		hosts = append(hosts, host)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("iterate proxy hosts: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close proxy host rows: %w", err)
	}

	for index := range hosts {
		domains, err := domainsForHost(ctx, tx, hosts[index].ID)
		if err != nil {
			return nil, err
		}
		hosts[index].DomainNames = domains
		headers, err := headersForHost(ctx, tx, hosts[index].ID)
		if err != nil {
			return nil, err
		}
		hosts[index].CustomHeaders = headers
		if err := attachAccessList(ctx, tx, &hosts[index], db.dataDir); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit proxy host list transaction: %w", err)
	}
	return hosts, nil
}

// ProxyHostByID returns a proxy host and its domains.
func (db *DB) ProxyHostByID(ctx context.Context, id int64) (model.ProxyHost, error) {
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return model.ProxyHost{}, fmt.Errorf("begin proxy host transaction: %w", err)
	}
	defer tx.Rollback()

	row := tx.QueryRowContext(ctx, `
SELECT h.id, h.node_id, h.name, h.forward_scheme, h.forward_host, h.forward_port,
       h.websocket_enabled, h.enabled, h.certificate_id, h.force_ssl, h.access_list_id,
       COALESCE(c.certificate_path, ''), COALESCE(c.private_key_path, ''),
       h.advanced_config, h.created_at, h.updated_at
FROM proxy_hosts h
LEFT JOIN certificates c ON c.id = h.certificate_id
WHERE h.id = ?`, id)

	host, err := scanProxyHost(row)
	if errors.Is(err, sql.ErrNoRows) {
		return model.ProxyHost{}, store.ErrNotFound
	}
	if err != nil {
		return model.ProxyHost{}, fmt.Errorf("get proxy host: %w", err)
	}
	host.DomainNames, err = domainsForHost(ctx, tx, host.ID)
	if err != nil {
		return model.ProxyHost{}, err
	}
	host.CustomHeaders, err = headersForHost(ctx, tx, host.ID)
	if err != nil {
		return model.ProxyHost{}, err
	}
	if err := attachAccessList(ctx, tx, &host, db.dataDir); err != nil {
		return model.ProxyHost{}, err
	}
	if err := tx.Commit(); err != nil {
		return model.ProxyHost{}, fmt.Errorf("commit proxy host transaction: %w", err)
	}
	return host, nil
}

// CreateProxyHost inserts a proxy host and all of its domain names.
func (db *DB) CreateProxyHost(ctx context.Context, host model.ProxyHost) (model.ProxyHost, error) {
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return model.ProxyHost{}, fmt.Errorf("begin create proxy host transaction: %w", err)
	}
	defer tx.Rollback()

	now := time.Now().UTC()
	result, err := tx.ExecContext(ctx, `
INSERT INTO proxy_hosts (
    node_id, name, forward_scheme, forward_host, forward_port,
    websocket_enabled, enabled, certificate_id, force_ssl, access_list_id,
    advanced_config, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		host.NodeID, host.Name, host.ForwardScheme, host.ForwardHost, host.ForwardPort,
		host.WebSocketEnabled, host.Enabled, host.CertificateID, host.ForceSSL, host.AccessListID,
		host.AdvancedConfig, now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano),
	)
	if err != nil {
		return model.ProxyHost{}, translateWriteError("create proxy host", err)
	}

	id, err := result.LastInsertId()
	if err != nil {
		return model.ProxyHost{}, fmt.Errorf("read created proxy host id: %w", err)
	}
	if err := insertDomains(ctx, tx, id, host.DomainNames); err != nil {
		return model.ProxyHost{}, err
	}
	if err := insertHeaders(ctx, tx, id, host.CustomHeaders); err != nil {
		return model.ProxyHost{}, err
	}
	if err := tx.Commit(); err != nil {
		return model.ProxyHost{}, translateWriteError("commit proxy host", err)
	}

	return db.ProxyHostByID(ctx, id)
}

// UpdateProxyHost updates a proxy host and replaces its domain list.
func (db *DB) UpdateProxyHost(ctx context.Context, host model.ProxyHost) (model.ProxyHost, error) {
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return model.ProxyHost{}, fmt.Errorf("begin update proxy host transaction: %w", err)
	}
	defer tx.Rollback()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	result, err := tx.ExecContext(ctx, `
UPDATE proxy_hosts
SET node_id = ?, name = ?, forward_scheme = ?, forward_host = ?, forward_port = ?,
    websocket_enabled = ?, enabled = ?, certificate_id = ?, force_ssl = ?,
    access_list_id = ?, advanced_config = ?, updated_at = ?
WHERE id = ?`,
		host.NodeID, host.Name, host.ForwardScheme, host.ForwardHost, host.ForwardPort,
		host.WebSocketEnabled, host.Enabled, host.CertificateID, host.ForceSSL,
		host.AccessListID, host.AdvancedConfig, now, host.ID,
	)
	if err != nil {
		return model.ProxyHost{}, translateWriteError("update proxy host", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return model.ProxyHost{}, fmt.Errorf("read updated proxy host count: %w", err)
	}
	if rows == 0 {
		return model.ProxyHost{}, store.ErrNotFound
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM proxy_host_domains WHERE proxy_host_id = ?`, host.ID); err != nil {
		return model.ProxyHost{}, fmt.Errorf("clear proxy host domains: %w", err)
	}
	if err := insertDomains(ctx, tx, host.ID, host.DomainNames); err != nil {
		return model.ProxyHost{}, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM proxy_host_headers WHERE proxy_host_id = ?`, host.ID); err != nil {
		return model.ProxyHost{}, fmt.Errorf("clear proxy host headers: %w", err)
	}
	if err := insertHeaders(ctx, tx, host.ID, host.CustomHeaders); err != nil {
		return model.ProxyHost{}, err
	}
	if err := tx.Commit(); err != nil {
		return model.ProxyHost{}, translateWriteError("commit proxy host update", err)
	}

	return db.ProxyHostByID(ctx, host.ID)
}

// DeleteProxyHost removes a proxy host and its domains.
func (db *DB) DeleteProxyHost(ctx context.Context, id int64) error {
	result, err := db.db.ExecContext(ctx, `DELETE FROM proxy_hosts WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete proxy host: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read deleted proxy host count: %w", err)
	}
	if rows == 0 {
		return store.ErrNotFound
	}
	return nil
}

// GetSetting returns one persisted application setting.
func (db *DB) GetSetting(ctx context.Context, key string) (string, error) {
	var value string
	if err := db.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&value); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", store.ErrNotFound
		}
		return "", fmt.Errorf("get setting %s: %w", key, err)
	}
	return value, nil
}

// SetSetting creates or updates one persisted application setting.
func (db *DB) SetSetting(ctx context.Context, key, value string) error {
	_, err := db.db.ExecContext(ctx, `
INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("set setting %s: %w", key, err)
	}
	return nil
}

// ListAccessLists returns all access lists, newest first.
func (db *DB) ListAccessLists(ctx context.Context) ([]model.AccessList, error) {
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin access list transaction: %w", err)
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `
SELECT id, name, satisfy_any, pass_auth, created_at, updated_at
FROM access_lists ORDER BY id DESC`)
	if err != nil {
		return nil, fmt.Errorf("list access lists: %w", err)
	}
	lists := make([]model.AccessList, 0)
	for rows.Next() {
		list, err := scanAccessListBase(rows)
		if err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan access list: %w", err)
		}
		lists = append(lists, list)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("iterate access lists: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for index := range lists {
		if err := fillAccessList(ctx, tx, &lists[index]); err != nil {
			return nil, err
		}
		lists[index].AuthFilePath, _ = accesslist.AuthFilePath(db.dataDir, lists[index].ID)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit access list list transaction: %w", err)
	}
	return lists, nil
}

// AccessListByID returns one access list with its rules and users.
func (db *DB) AccessListByID(ctx context.Context, id int64) (model.AccessList, error) {
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return model.AccessList{}, fmt.Errorf("begin access list transaction: %w", err)
	}
	defer tx.Rollback()

	list, err := accessListByIDQuery(ctx, tx, id)
	if err != nil {
		return model.AccessList{}, err
	}
	if err := fillAccessList(ctx, tx, &list); err != nil {
		return model.AccessList{}, err
	}
	list.AuthFilePath, _ = accesslist.AuthFilePath(db.dataDir, list.ID)
	if err := tx.Commit(); err != nil {
		return model.AccessList{}, fmt.Errorf("commit access list transaction: %w", err)
	}
	return list, nil
}

// CreateAccessList inserts an access list with its rules and users.
func (db *DB) CreateAccessList(ctx context.Context, list model.AccessList) (model.AccessList, error) {
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return model.AccessList{}, fmt.Errorf("begin create access list transaction: %w", err)
	}
	defer tx.Rollback()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	result, err := tx.ExecContext(ctx, `
INSERT INTO access_lists (name, satisfy_any, pass_auth, created_at, updated_at)
VALUES (?, ?, ?, ?, ?)`, list.Name, list.SatisfyAny, list.PassAuth, now, now)
	if err != nil {
		return model.AccessList{}, translateWriteError("create access list", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return model.AccessList{}, fmt.Errorf("read created access list id: %w", err)
	}
	if err := insertAccessListDetails(ctx, tx, id, list); err != nil {
		return model.AccessList{}, err
	}
	if err := tx.Commit(); err != nil {
		return model.AccessList{}, translateWriteError("commit access list", err)
	}
	return db.AccessListByID(ctx, id)
}

// UpdateAccessList updates an access list and replaces its rules and users.
func (db *DB) UpdateAccessList(ctx context.Context, list model.AccessList) (model.AccessList, error) {
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return model.AccessList{}, fmt.Errorf("begin update access list transaction: %w", err)
	}
	defer tx.Rollback()

	result, err := tx.ExecContext(ctx, `
UPDATE access_lists
SET name = ?, satisfy_any = ?, pass_auth = ?, updated_at = ?
WHERE id = ?`, list.Name, list.SatisfyAny, list.PassAuth, time.Now().UTC().Format(time.RFC3339Nano), list.ID)
	if err != nil {
		return model.AccessList{}, translateWriteError("update access list", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return model.AccessList{}, fmt.Errorf("read updated access list count: %w", err)
	}
	if rows == 0 {
		return model.AccessList{}, store.ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM access_list_clients WHERE access_list_id = ?`, list.ID); err != nil {
		return model.AccessList{}, fmt.Errorf("clear access list clients: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM access_list_users WHERE access_list_id = ?`, list.ID); err != nil {
		return model.AccessList{}, fmt.Errorf("clear access list users: %w", err)
	}
	if err := insertAccessListDetails(ctx, tx, list.ID, list); err != nil {
		return model.AccessList{}, err
	}
	if err := tx.Commit(); err != nil {
		return model.AccessList{}, translateWriteError("commit access list update", err)
	}
	return db.AccessListByID(ctx, list.ID)
}

// DeleteAccessList removes an unused access list.
func (db *DB) DeleteAccessList(ctx context.Context, id int64) error {
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin access list delete transaction: %w", err)
	}
	defer tx.Rollback()

	var references int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM proxy_hosts WHERE access_list_id = ?`, id).Scan(&references); err != nil {
		return fmt.Errorf("check access list references: %w", err)
	}
	if references > 0 {
		return store.ErrConflict
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM access_lists WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete access list: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read deleted access list count: %w", err)
	}
	if rows == 0 {
		return store.ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit access list delete: %w", err)
	}
	return nil
}

func scanAccessListBase(row scanner) (model.AccessList, error) {
	var list model.AccessList
	var satisfyAny, passAuth bool
	var createdAt, updatedAt string
	if err := row.Scan(&list.ID, &list.Name, &satisfyAny, &passAuth, &createdAt, &updatedAt); err != nil {
		return model.AccessList{}, err
	}
	list.SatisfyAny = satisfyAny
	list.PassAuth = passAuth
	var err error
	list.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt)
	if err != nil {
		return model.AccessList{}, fmt.Errorf("parse access list created_at: %w", err)
	}
	list.UpdatedAt, err = time.Parse(time.RFC3339Nano, updatedAt)
	if err != nil {
		return model.AccessList{}, fmt.Errorf("parse access list updated_at: %w", err)
	}
	list.Clients = make([]model.AccessListClient, 0)
	list.Users = make([]model.AccessListUser, 0)
	return list, nil
}

func accessListByIDQuery(ctx context.Context, queryer contextQueryer, id int64) (model.AccessList, error) {
	rows, err := queryer.QueryContext(ctx, `
SELECT id, name, satisfy_any, pass_auth, created_at, updated_at
FROM access_lists WHERE id = ?`, id)
	if err != nil {
		return model.AccessList{}, fmt.Errorf("get access list: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return model.AccessList{}, fmt.Errorf("get access list: %w", err)
		}
		return model.AccessList{}, store.ErrNotFound
	}
	list, err := scanAccessListBase(rows)
	if err != nil {
		return model.AccessList{}, fmt.Errorf("scan access list: %w", err)
	}
	if err := rows.Close(); err != nil {
		return model.AccessList{}, fmt.Errorf("close access list rows: %w", err)
	}
	return list, nil
}

func fillAccessList(ctx context.Context, queryer contextQueryer, list *model.AccessList) error {
	clientRows, err := queryer.QueryContext(ctx, `
SELECT address, directive FROM access_list_clients
WHERE access_list_id = ? ORDER BY position, id`, list.ID)
	if err != nil {
		return fmt.Errorf("list access list clients: %w", err)
	}
	list.Clients = make([]model.AccessListClient, 0)
	for clientRows.Next() {
		var client model.AccessListClient
		if err := clientRows.Scan(&client.Address, &client.Directive); err != nil {
			clientRows.Close()
			return fmt.Errorf("scan access list client: %w", err)
		}
		list.Clients = append(list.Clients, client)
	}
	if err := clientRows.Err(); err != nil {
		clientRows.Close()
		return fmt.Errorf("iterate access list clients: %w", err)
	}
	if err := clientRows.Close(); err != nil {
		return err
	}

	userRows, err := queryer.QueryContext(ctx, `
SELECT username, password_hash FROM access_list_users
WHERE access_list_id = ? ORDER BY position, id`, list.ID)
	if err != nil {
		return fmt.Errorf("list access list users: %w", err)
	}
	list.Users = make([]model.AccessListUser, 0)
	for userRows.Next() {
		var user model.AccessListUser
		if err := userRows.Scan(&user.Username, &user.PasswordHash); err != nil {
			userRows.Close()
			return fmt.Errorf("scan access list user: %w", err)
		}
		list.Users = append(list.Users, user)
	}
	if err := userRows.Err(); err != nil {
		userRows.Close()
		return fmt.Errorf("iterate access list users: %w", err)
	}
	return userRows.Close()
}

func insertAccessListDetails(ctx context.Context, tx *sql.Tx, id int64, list model.AccessList) error {
	for position, client := range list.Clients {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO access_list_clients (access_list_id, address, directive, position)
VALUES (?, ?, ?, ?)`, id, client.Address, client.Directive, position); err != nil {
			return translateWriteError("create access list client", err)
		}
	}
	for position, user := range list.Users {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO access_list_users (access_list_id, username, password_hash, position)
VALUES (?, ?, ?, ?)`, id, user.Username, user.PasswordHash, position); err != nil {
			return translateWriteError("create access list user", err)
		}
	}
	return nil
}

func attachAccessList(ctx context.Context, queryer contextQueryer, host *model.ProxyHost, dataDir string) error {
	if host.AccessListID == nil {
		host.AccessList = nil
		return nil
	}
	list, err := accessListByIDQuery(ctx, queryer, *host.AccessListID)
	if err != nil {
		return fmt.Errorf("load proxy host access list: %w", err)
	}
	if err := fillAccessList(ctx, queryer, &list); err != nil {
		return err
	}
	list.AuthFilePath, _ = accesslist.AuthFilePath(dataDir, list.ID)
	host.AccessList = &list
	return nil
}

// ListCertificates returns all managed certificates, newest first.
func (db *DB) ListCertificates(ctx context.Context) ([]model.Certificate, error) {
	rows, err := db.db.QueryContext(ctx, `
SELECT id, name, domains_json, email, provider, status,
       certificate_path, private_key_path, not_before, not_after,
       last_error, created_at, updated_at
FROM certificates
ORDER BY id DESC`)
	if err != nil {
		return nil, fmt.Errorf("list certificates: %w", err)
	}
	defer rows.Close()

	certificates := make([]model.Certificate, 0)
	for rows.Next() {
		certificate, err := scanCertificate(rows)
		if err != nil {
			return nil, fmt.Errorf("scan certificate: %w", err)
		}
		certificates = append(certificates, certificate)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate certificates: %w", err)
	}
	return certificates, nil
}

// CertificateByID returns a managed certificate.
func (db *DB) CertificateByID(ctx context.Context, id int64) (model.Certificate, error) {
	row := db.db.QueryRowContext(ctx, `
SELECT id, name, domains_json, email, provider, status,
       certificate_path, private_key_path, not_before, not_after,
       last_error, created_at, updated_at
FROM certificates WHERE id = ?`, id)
	certificate, err := scanCertificate(row)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Certificate{}, store.ErrNotFound
	}
	if err != nil {
		return model.Certificate{}, fmt.Errorf("get certificate: %w", err)
	}
	return certificate, nil
}

// CreateCertificate inserts a managed certificate record.
func (db *DB) CreateCertificate(ctx context.Context, certificate model.Certificate) (model.Certificate, error) {
	domains, err := json.Marshal(certificate.Domains)
	if err != nil {
		return model.Certificate{}, fmt.Errorf("encode certificate domains: %w", err)
	}
	now := time.Now().UTC()
	result, err := db.db.ExecContext(ctx, `
INSERT INTO certificates (
    name, domains_json, email, provider, status,
    certificate_path, private_key_path, not_before, not_after,
    last_error, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		certificate.Name, string(domains), certificate.Email, certificate.Provider, certificate.Status,
		certificate.CertificatePath, certificate.PrivateKeyPath,
		formatOptionalTime(certificate.NotBefore), formatOptionalTime(certificate.NotAfter),
		certificate.LastError, now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano),
	)
	if err != nil {
		return model.Certificate{}, translateWriteError("create certificate", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return model.Certificate{}, fmt.Errorf("read created certificate id: %w", err)
	}
	return db.CertificateByID(ctx, id)
}

// UpdateCertificate updates a managed certificate record.
func (db *DB) UpdateCertificate(ctx context.Context, certificate model.Certificate) (model.Certificate, error) {
	domains, err := json.Marshal(certificate.Domains)
	if err != nil {
		return model.Certificate{}, fmt.Errorf("encode certificate domains: %w", err)
	}
	result, err := db.db.ExecContext(ctx, `
UPDATE certificates
SET name = ?, domains_json = ?, email = ?, provider = ?, status = ?,
    certificate_path = ?, private_key_path = ?, not_before = ?, not_after = ?,
    last_error = ?, updated_at = ?
WHERE id = ?`,
		certificate.Name, string(domains), certificate.Email, certificate.Provider, certificate.Status,
		certificate.CertificatePath, certificate.PrivateKeyPath,
		formatOptionalTime(certificate.NotBefore), formatOptionalTime(certificate.NotAfter),
		certificate.LastError, time.Now().UTC().Format(time.RFC3339Nano), certificate.ID,
	)
	if err != nil {
		return model.Certificate{}, translateWriteError("update certificate", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return model.Certificate{}, fmt.Errorf("read updated certificate count: %w", err)
	}
	if rows == 0 {
		return model.Certificate{}, store.ErrNotFound
	}
	return db.CertificateByID(ctx, certificate.ID)
}

// DeleteCertificate removes an unused certificate record.
func (db *DB) DeleteCertificate(ctx context.Context, id int64) error {
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin certificate delete transaction: %w", err)
	}
	defer tx.Rollback()

	var references int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM proxy_hosts WHERE certificate_id = ?`, id).Scan(&references); err != nil {
		return fmt.Errorf("check certificate references: %w", err)
	}
	if references > 0 {
		return store.ErrConflict
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM certificates WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete certificate: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read deleted certificate count: %w", err)
	}
	if rows == 0 {
		return store.ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit certificate delete: %w", err)
	}
	return nil
}

// ListDueCertificates returns issued certificates expiring before the supplied time.
func (db *DB) ListDueCertificates(ctx context.Context, before time.Time) ([]model.Certificate, error) {
	rows, err := db.db.QueryContext(ctx, `
SELECT id, name, domains_json, email, provider, status,
       certificate_path, private_key_path, not_before, not_after,
       last_error, created_at, updated_at
FROM certificates
WHERE status = 'issued' AND not_after <> '' AND julianday(not_after) <= julianday(?)
ORDER BY julianday(not_after) ASC`, before.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, fmt.Errorf("list due certificates: %w", err)
	}
	defer rows.Close()

	certificates := make([]model.Certificate, 0)
	for rows.Next() {
		certificate, err := scanCertificate(rows)
		if err != nil {
			return nil, fmt.Errorf("scan due certificate: %w", err)
		}
		certificates = append(certificates, certificate)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate due certificates: %w", err)
	}
	return certificates, nil
}

// Close closes the underlying database.
func (db *DB) Close() error {
	return db.db.Close()
}

type contextQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func domainsForHost(ctx context.Context, queryer contextQueryer, hostID int64) ([]string, error) {
	rows, err := queryer.QueryContext(ctx, `
SELECT domain FROM proxy_host_domains
WHERE proxy_host_id = ? ORDER BY id`, hostID)
	if err != nil {
		return nil, fmt.Errorf("list proxy host domains: %w", err)
	}
	defer rows.Close()

	domains := make([]string, 0)
	for rows.Next() {
		var domain string
		if err := rows.Scan(&domain); err != nil {
			return nil, fmt.Errorf("scan proxy host domain: %w", err)
		}
		domains = append(domains, domain)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate proxy host domains: %w", err)
	}
	return domains, nil
}

func insertDomains(ctx context.Context, tx *sql.Tx, hostID int64, domains []string) error {
	for _, domain := range domains {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO proxy_host_domains (proxy_host_id, domain)
VALUES (?, ?)`, hostID, domain); err != nil {
			return translateWriteError("create proxy host domain", err)
		}
	}
	return nil
}

func insertHeaders(ctx context.Context, tx *sql.Tx, hostID int64, headers []model.ProxyHeader) error {
	for position, header := range headers {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO proxy_host_headers (proxy_host_id, name, value, position)
VALUES (?, ?, ?, ?)`, hostID, header.Name, header.Value, position); err != nil {
			return translateWriteError("create proxy host header", err)
		}
	}
	return nil
}

func headersForHost(ctx context.Context, queryer contextQueryer, hostID int64) ([]model.ProxyHeader, error) {
	rows, err := queryer.QueryContext(ctx, `
SELECT name, value FROM proxy_host_headers
WHERE proxy_host_id = ? ORDER BY position, id`, hostID)
	if err != nil {
		return nil, fmt.Errorf("list proxy host headers: %w", err)
	}
	defer rows.Close()

	headers := make([]model.ProxyHeader, 0)
	for rows.Next() {
		var header model.ProxyHeader
		if err := rows.Scan(&header.Name, &header.Value); err != nil {
			return nil, fmt.Errorf("scan proxy host header: %w", err)
		}
		headers = append(headers, header)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate proxy host headers: %w", err)
	}
	return headers, nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanUser(row scanner) (model.User, error) {
	var user model.User
	var mustChangePassword bool
	var createdAt, updatedAt string
	if err := row.Scan(
		&user.ID,
		&user.Email,
		&user.PasswordHash,
		&user.Name,
		&mustChangePassword,
		&user.CredentialVersion,
		&createdAt,
		&updatedAt,
	); err != nil {
		return model.User{}, err
	}

	user.MustChangePassword = mustChangePassword
	var err error
	user.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt)
	if err != nil {
		return model.User{}, fmt.Errorf("parse user created_at: %w", err)
	}
	user.UpdatedAt, err = time.Parse(time.RFC3339Nano, updatedAt)
	if err != nil {
		return model.User{}, fmt.Errorf("parse user updated_at: %w", err)
	}
	return user, nil
}

func scanProxyHost(row scanner) (model.ProxyHost, error) {
	var host model.ProxyHost
	var websocketEnabled, enabled, forceSSL bool
	var certificateID, accessListID sql.NullInt64
	var createdAt, updatedAt string
	if err := row.Scan(
		&host.ID,
		&host.NodeID,
		&host.Name,
		&host.ForwardScheme,
		&host.ForwardHost,
		&host.ForwardPort,
		&websocketEnabled,
		&enabled,
		&certificateID,
		&forceSSL,
		&accessListID,
		&host.SSLCertificatePath,
		&host.SSLPrivateKeyPath,
		&host.AdvancedConfig,
		&createdAt,
		&updatedAt,
	); err != nil {
		return model.ProxyHost{}, err
	}

	host.WebSocketEnabled = websocketEnabled
	host.Enabled = enabled
	host.ForceSSL = forceSSL
	if certificateID.Valid {
		value := certificateID.Int64
		host.CertificateID = &value
	}
	if accessListID.Valid {
		value := accessListID.Int64
		host.AccessListID = &value
	}
	var err error
	host.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt)
	if err != nil {
		return model.ProxyHost{}, fmt.Errorf("parse proxy host created_at: %w", err)
	}
	host.UpdatedAt, err = time.Parse(time.RFC3339Nano, updatedAt)
	if err != nil {
		return model.ProxyHost{}, fmt.Errorf("parse proxy host updated_at: %w", err)
	}
	return host, nil
}

func scanCertificate(row scanner) (model.Certificate, error) {
	var certificate model.Certificate
	var domainsJSON, notBefore, notAfter, createdAt, updatedAt string
	if err := row.Scan(
		&certificate.ID,
		&certificate.Name,
		&domainsJSON,
		&certificate.Email,
		&certificate.Provider,
		&certificate.Status,
		&certificate.CertificatePath,
		&certificate.PrivateKeyPath,
		&notBefore,
		&notAfter,
		&certificate.LastError,
		&createdAt,
		&updatedAt,
	); err != nil {
		return model.Certificate{}, err
	}
	if err := json.Unmarshal([]byte(domainsJSON), &certificate.Domains); err != nil {
		return model.Certificate{}, fmt.Errorf("decode certificate domains: %w", err)
	}
	var err error
	if notBefore != "" {
		value, err := time.Parse(time.RFC3339Nano, notBefore)
		if err != nil {
			return model.Certificate{}, fmt.Errorf("parse certificate not_before: %w", err)
		}
		certificate.NotBefore = &value
	}
	if notAfter != "" {
		value, err := time.Parse(time.RFC3339Nano, notAfter)
		if err != nil {
			return model.Certificate{}, fmt.Errorf("parse certificate not_after: %w", err)
		}
		certificate.NotAfter = &value
	}
	certificate.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt)
	if err != nil {
		return model.Certificate{}, fmt.Errorf("parse certificate created_at: %w", err)
	}
	certificate.UpdatedAt, err = time.Parse(time.RFC3339Nano, updatedAt)
	if err != nil {
		return model.Certificate{}, fmt.Errorf("parse certificate updated_at: %w", err)
	}
	return certificate, nil
}

func formatOptionalTime(value *time.Time) string {
	if value == nil {
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func translateWriteError(operation string, err error) error {
	if isUniqueViolation(err) {
		return fmt.Errorf("%s: %w", operation, store.ErrConflict)
	}
	return fmt.Errorf("%s: %w", operation, err)
}

func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unique constraint") || strings.Contains(message, "constraint failed: unique")
}
