package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/store"
)

func scanEdgeNode(row interface{ Scan(...any) error }) (model.EdgeNode, error) {
	var node model.EdgeNode
	var lastSeen, createdAt, updatedAt string
	if err := row.Scan(
		&node.ID, &node.Name, &node.URL,
		&node.SSHHost, &node.SSHPort, &node.SSHUser, &node.SSHHostKey,
		&node.Version, &node.LastError, &lastSeen, &createdAt, &updatedAt,
	); err != nil {
		return model.EdgeNode{}, err
	}
	if lastSeen != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, lastSeen); err == nil {
			node.LastSeenAt = &parsed
		}
	}
	if parsed, err := time.Parse(time.RFC3339Nano, createdAt); err == nil {
		node.CreatedAt = parsed
	}
	if parsed, err := time.Parse(time.RFC3339Nano, updatedAt); err == nil {
		node.UpdatedAt = parsed
	}
	return node, nil
}

// ListEdgeNodes returns all registered edge nodes.
func (db *DB) ListEdgeNodes(ctx context.Context) ([]model.EdgeNode, error) {
	rows, err := db.db.QueryContext(ctx, `
SELECT id, name, url, ssh_host, ssh_port, ssh_user, ssh_host_key,
       version, last_error, last_seen_at, created_at, updated_at
FROM edge_nodes ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("list edge nodes: %w", err)
	}
	defer rows.Close()
	nodes := make([]model.EdgeNode, 0)
	for rows.Next() {
		node, err := scanEdgeNode(rows)
		if err != nil {
			return nil, fmt.Errorf("scan edge node: %w", err)
		}
		nodes = append(nodes, node)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate edge nodes: %w", err)
	}
	return nodes, nil
}

// EdgeNodeByID returns a single edge node.
func (db *DB) EdgeNodeByID(ctx context.Context, id int64) (model.EdgeNode, error) {
	row := db.db.QueryRowContext(ctx, `
SELECT id, name, url, ssh_host, ssh_port, ssh_user, ssh_host_key,
       version, last_error, last_seen_at, created_at, updated_at
FROM edge_nodes WHERE id = ?`, id)
	node, err := scanEdgeNode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return model.EdgeNode{}, store.ErrNotFound
	}
	if err != nil {
		return model.EdgeNode{}, fmt.Errorf("get edge node: %w", err)
	}
	return node, nil
}

// CreateEdgeNode inserts an edge node.
func (db *DB) CreateEdgeNode(ctx context.Context, node model.EdgeNode) (model.EdgeNode, error) {
	now := time.Now().UTC()
	result, err := db.db.ExecContext(ctx, `
INSERT INTO edge_nodes (name, url, ssh_host, ssh_port, ssh_user, ssh_host_key,
    version, last_error, last_seen_at, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, '', '', '', ?, ?)`,
		node.Name, node.URL, node.SSHHost, node.SSHPort, node.SSHUser, node.SSHHostKey,
		now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	if err != nil {
		return model.EdgeNode{}, fmt.Errorf("create edge node: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return model.EdgeNode{}, fmt.Errorf("read edge node id: %w", err)
	}
	return db.EdgeNodeByID(ctx, id)
}

// UpdateEdgeNode persists mutable edge node fields and status.
func (db *DB) UpdateEdgeNode(ctx context.Context, node model.EdgeNode) error {
	lastSeen := ""
	if node.LastSeenAt != nil {
		lastSeen = node.LastSeenAt.UTC().Format(time.RFC3339Nano)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	result, err := db.db.ExecContext(ctx, `
UPDATE edge_nodes
SET name = ?, url = ?, ssh_host = ?, ssh_port = ?, ssh_user = ?, ssh_host_key = ?,
    version = ?, last_error = ?, last_seen_at = ?, updated_at = ?
WHERE id = ?`,
		node.Name, node.URL, node.SSHHost, node.SSHPort, node.SSHUser, node.SSHHostKey,
		node.Version, node.LastError, lastSeen, now, node.ID)
	if err != nil {
		return fmt.Errorf("update edge node: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read updated edge node count: %w", err)
	}
	if rows == 0 {
		return store.ErrNotFound
	}
	return nil
}

// DeleteEdgeNode removes an edge node.
func (db *DB) DeleteEdgeNode(ctx context.Context, id int64) error {
	result, err := db.db.ExecContext(ctx, `DELETE FROM edge_nodes WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete edge node: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read deleted edge node count: %w", err)
	}
	if rows == 0 {
		return store.ErrNotFound
	}
	return nil
}
