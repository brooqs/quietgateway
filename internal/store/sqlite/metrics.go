package sqlite

import (
	"context"
	"fmt"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
)

// RecordMetricSample inserts one resource history sample.
func (db *DB) RecordMetricSample(ctx context.Context, sample model.MetricSample) error {
	sampledAt := sample.SampledAt
	if sampledAt.IsZero() {
		sampledAt = time.Now().UTC()
	}
	sampledAt = sampledAt.UTC()
	_, err := db.db.ExecContext(ctx, `
INSERT INTO metric_samples (
    entity_type, entity_id, sampled_at, sampled_unix_ms, online,
    load1, cpu_count, memory_used, memory_total, disk_used, disk_total, uptime_seconds
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sample.EntityType, sample.EntityID, sampledAt.Format(time.RFC3339Nano), sampledAt.UnixMilli(), sample.Online,
		sample.Load1, sample.CPUCount, sample.MemoryUsedBytes, sample.MemoryTotalBytes,
		sample.DiskUsedBytes, sample.DiskTotalBytes, sample.UptimeSeconds,
	)
	if err != nil {
		return fmt.Errorf("record metric sample: %w", err)
	}
	return nil
}

// ListMetricSamples returns samples for one entity at or after since,
// ordered oldest first.
func (db *DB) ListMetricSamples(ctx context.Context, entityType string, entityID int64, since time.Time) ([]model.MetricSample, error) {
	rows, err := db.db.QueryContext(ctx, `
SELECT sampled_at, online, load1, cpu_count, memory_used, memory_total,
       disk_used, disk_total, uptime_seconds
FROM metric_samples
WHERE entity_type = ? AND entity_id = ? AND sampled_unix_ms >= ?
ORDER BY sampled_unix_ms ASC, id ASC`,
		entityType, entityID, since.UTC().UnixMilli())
	if err != nil {
		return nil, fmt.Errorf("list metric samples: %w", err)
	}
	defer rows.Close()
	samples := make([]model.MetricSample, 0)
	for rows.Next() {
		var sample model.MetricSample
		var sampledAt string
		var online int
		if err := rows.Scan(
			&sampledAt, &online, &sample.Load1, &sample.CPUCount,
			&sample.MemoryUsedBytes, &sample.MemoryTotalBytes,
			&sample.DiskUsedBytes, &sample.DiskTotalBytes, &sample.UptimeSeconds,
		); err != nil {
			return nil, fmt.Errorf("scan metric sample: %w", err)
		}
		parsed, parseErr := time.Parse(time.RFC3339Nano, sampledAt)
		if parseErr != nil {
			return nil, fmt.Errorf("parse metric sample time: %w", parseErr)
		}
		sample.EntityType = entityType
		sample.EntityID = entityID
		sample.SampledAt = parsed.UTC()
		sample.Online = online != 0
		samples = append(samples, sample)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate metric samples: %w", err)
	}
	return samples, nil
}

// PruneMetricSamples deletes samples older than before.
func (db *DB) PruneMetricSamples(ctx context.Context, before time.Time) error {
	if _, err := db.db.ExecContext(ctx,
		`DELETE FROM metric_samples WHERE sampled_unix_ms < ?`, before.UTC().UnixMilli()); err != nil {
		return fmt.Errorf("prune metric samples: %w", err)
	}
	return nil
}
