package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/brooqs/npm-go/internal/model"
	"github.com/brooqs/npm-go/internal/store"
	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

// DB is a SQLite-backed implementation of store.Store.
type DB struct {
	db *sql.DB
}

// Open opens or creates a SQLite database in dataDir.
func Open(dataDir string) (*DB, error) {
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}

	path := filepath.Join(dataDir, "npm-go.db")
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)", path)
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

	return &DB{db: db}, nil
}

// Migrate creates or updates the database schema.
func (db *DB) Migrate(ctx context.Context) error {
	const schema = `
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS proxy_hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    forward_scheme TEXT NOT NULL,
    forward_host TEXT NOT NULL,
    forward_port INTEGER NOT NULL,
    websocket_enabled INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS proxy_host_domains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proxy_host_id INTEGER NOT NULL REFERENCES proxy_hosts(id) ON DELETE CASCADE,
    domain TEXT NOT NULL UNIQUE COLLATE NOCASE
);
CREATE INDEX IF NOT EXISTS idx_proxy_host_domains_host_id ON proxy_host_domains(proxy_host_id);
`

	if _, err := db.db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("apply database schema: %w", err)
	}
	return nil
}

// BootstrapAdmin creates the initial administrator if it does not exist.
func (db *DB) BootstrapAdmin(ctx context.Context, email, password, name string) (bool, error) {
	email = strings.ToLower(strings.TrimSpace(email))

	var existingID int64
	err := db.db.QueryRowContext(ctx, `SELECT id FROM users WHERE email = ?`, email).Scan(&existingID)
	if err == nil {
		return false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("look up administrator: %w", err)
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return false, fmt.Errorf("hash administrator password: %w", err)
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = db.db.ExecContext(ctx, `
INSERT INTO users (email, password_hash, name, created_at, updated_at)
VALUES (?, ?, ?, ?, ?)`, email, string(hash), name, now, now)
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
SELECT id, email, password_hash, name, created_at, updated_at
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

// CreateSession stores only the hash of a session token.
func (db *DB) CreateSession(ctx context.Context, tokenHash string, userID int64, expiresAt time.Time) error {
	_, err := db.db.ExecContext(ctx, `
INSERT INTO sessions (token_hash, user_id, expires_at, created_at)
VALUES (?, ?, ?, ?)`, tokenHash, userID, expiresAt.UTC().Format(time.RFC3339Nano), time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	return nil
}

// UserBySessionHash resolves a valid session to its user.
func (db *DB) UserBySessionHash(ctx context.Context, tokenHash string) (model.User, error) {
	row := db.db.QueryRowContext(ctx, `
SELECT u.id, u.email, u.password_hash, u.name, u.created_at, u.updated_at
FROM sessions s
JOIN users u ON u.id = s.user_id
WHERE s.token_hash = ? AND s.expires_at > ?`, tokenHash, time.Now().UTC().Format(time.RFC3339Nano))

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
	rows, err := db.db.QueryContext(ctx, `
SELECT id, name, forward_scheme, forward_host, forward_port,
       websocket_enabled, enabled, created_at, updated_at
FROM proxy_hosts
ORDER BY id DESC`)
	if err != nil {
		return nil, fmt.Errorf("list proxy hosts: %w", err)
	}
	defer rows.Close()

	hosts := make([]model.ProxyHost, 0)
	for rows.Next() {
		host, err := scanProxyHost(rows)
		if err != nil {
			return nil, fmt.Errorf("scan proxy host: %w", err)
		}
		hosts = append(hosts, host)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate proxy hosts: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close proxy host rows: %w", err)
	}

	// Domain queries are intentionally performed after the host result set is
	// closed. The SQLite pool is kept small, so nested queries would otherwise
	// wait for the same connection indefinitely.
	for index := range hosts {
		domains, err := db.domainsForHost(ctx, hosts[index].ID)
		if err != nil {
			return nil, err
		}
		hosts[index].DomainNames = domains
	}
	return hosts, nil
}

// ProxyHostByID returns a proxy host and its domains.
func (db *DB) ProxyHostByID(ctx context.Context, id int64) (model.ProxyHost, error) {
	row := db.db.QueryRowContext(ctx, `
SELECT id, name, forward_scheme, forward_host, forward_port,
       websocket_enabled, enabled, created_at, updated_at
FROM proxy_hosts WHERE id = ?`, id)

	host, err := scanProxyHost(row)
	if errors.Is(err, sql.ErrNoRows) {
		return model.ProxyHost{}, store.ErrNotFound
	}
	if err != nil {
		return model.ProxyHost{}, fmt.Errorf("get proxy host: %w", err)
	}
	host.DomainNames, err = db.domainsForHost(ctx, host.ID)
	if err != nil {
		return model.ProxyHost{}, err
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
    name, forward_scheme, forward_host, forward_port,
    websocket_enabled, enabled, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		host.Name, host.ForwardScheme, host.ForwardHost, host.ForwardPort,
		host.WebSocketEnabled, host.Enabled, now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano),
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
SET name = ?, forward_scheme = ?, forward_host = ?, forward_port = ?,
    websocket_enabled = ?, enabled = ?, updated_at = ?
WHERE id = ?`,
		host.Name, host.ForwardScheme, host.ForwardHost, host.ForwardPort,
		host.WebSocketEnabled, host.Enabled, now, host.ID,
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

// Close closes the underlying database.
func (db *DB) Close() error {
	return db.db.Close()
}

func (db *DB) domainsForHost(ctx context.Context, hostID int64) ([]string, error) {
	rows, err := db.db.QueryContext(ctx, `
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

type scanner interface {
	Scan(dest ...any) error
}

func scanUser(row scanner) (model.User, error) {
	var user model.User
	var createdAt, updatedAt string
	if err := row.Scan(
		&user.ID,
		&user.Email,
		&user.PasswordHash,
		&user.Name,
		&createdAt,
		&updatedAt,
	); err != nil {
		return model.User{}, err
	}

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
	var websocketEnabled, enabled bool
	var createdAt, updatedAt string
	if err := row.Scan(
		&host.ID,
		&host.Name,
		&host.ForwardScheme,
		&host.ForwardHost,
		&host.ForwardPort,
		&websocketEnabled,
		&enabled,
		&createdAt,
		&updatedAt,
	); err != nil {
		return model.ProxyHost{}, err
	}

	host.WebSocketEnabled = websocketEnabled
	host.Enabled = enabled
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
