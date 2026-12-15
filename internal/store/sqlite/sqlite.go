package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/brooqs/npm-go/internal/model"
	"github.com/brooqs/npm-go/internal/password"
	"github.com/brooqs/npm-go/internal/store"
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
	if err := os.Chmod(dataDir, 0o750); err != nil {
		return nil, fmt.Errorf("restrict data directory permissions: %w", err)
	}

	absoluteDir, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, fmt.Errorf("resolve data directory: %w", err)
	}
	path := filepath.Join(absoluteDir, "npm-go.db")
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

	return &DB{db: db}, nil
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

CREATE TABLE IF NOT EXISTS proxy_hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    forward_scheme TEXT NOT NULL,
    forward_host TEXT NOT NULL,
    forward_port INTEGER NOT NULL,
    websocket_enabled INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    advanced_config TEXT NOT NULL DEFAULT '',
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
SELECT id, name, forward_scheme, forward_host, forward_port,
       websocket_enabled, enabled, advanced_config, created_at, updated_at
FROM proxy_hosts
ORDER BY id DESC`)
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
SELECT id, name, forward_scheme, forward_host, forward_port,
       websocket_enabled, enabled, advanced_config, created_at, updated_at
FROM proxy_hosts WHERE id = ?`, id)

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
    name, forward_scheme, forward_host, forward_port,
    websocket_enabled, enabled, advanced_config, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		host.Name, host.ForwardScheme, host.ForwardHost, host.ForwardPort,
		host.WebSocketEnabled, host.Enabled, host.AdvancedConfig,
		now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano),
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
SET name = ?, forward_scheme = ?, forward_host = ?, forward_port = ?,
    websocket_enabled = ?, enabled = ?, advanced_config = ?, updated_at = ?
WHERE id = ?`,
		host.Name, host.ForwardScheme, host.ForwardHost, host.ForwardPort,
		host.WebSocketEnabled, host.Enabled, host.AdvancedConfig, now, host.ID,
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
		&host.AdvancedConfig,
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
