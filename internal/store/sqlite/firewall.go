package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
)

// DefaultFirewallState returns the built-in firewall defaults used when
// no state row exists yet.
func DefaultFirewallState() model.FirewallState {
	return model.FirewallState{
		Mode:    "local",
		SSHPort: 22,
	}
}

// GetFirewallState returns the singleton firewall state. When the row
// does not exist yet, the built-in defaults are returned.
func (db *DB) GetFirewallState(ctx context.Context) (model.FirewallState, error) {
	const query = `
SELECT mode, secure_pending, pending_deadline, ssh_port, created_at, updated_at
FROM firewall_state WHERE id = 1`

	var state model.FirewallState
	var securePending int
	var pendingDeadline, createdAt, updatedAt string
	err := db.db.QueryRowContext(ctx, query).Scan(
		&state.Mode, &securePending, &pendingDeadline, &state.SSHPort,
		&createdAt, &updatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultFirewallState(), nil
	}
	if err != nil {
		return model.FirewallState{}, fmt.Errorf("get firewall state: %w", err)
	}
	state.SecurePending = securePending == 1
	if pendingDeadline != "" {
		deadline := parseSQLiteTime(pendingDeadline)
		state.PendingDeadline = &deadline
	}
	state.CreatedAt = parseSQLiteTime(createdAt)
	state.UpdatedAt = parseSQLiteTime(updatedAt)
	return state, nil
}

// SaveFirewallState upserts the singleton firewall state.
func (db *DB) SaveFirewallState(ctx context.Context, state model.FirewallState) error {
	deadline := formatSQLiteOptionalTime(state.PendingDeadline)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := db.db.ExecContext(ctx, `
INSERT INTO firewall_state (
    id, mode, secure_pending, pending_deadline, ssh_port, created_at, updated_at
) VALUES (1, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    mode = excluded.mode,
    secure_pending = excluded.secure_pending,
    pending_deadline = excluded.pending_deadline,
    ssh_port = excluded.ssh_port,
    updated_at = excluded.updated_at`,
		state.Mode, boolToInt(state.SecurePending), deadline, state.SSHPort, now, now)
	if err != nil {
		return fmt.Errorf("save firewall state: %w", err)
	}
	return nil
}
