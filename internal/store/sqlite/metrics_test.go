package sqlite

import (
	"context"
	"testing"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
)

func TestMetricSampleHistoryRoundTripAndPrune(t *testing.T) {
	ctx := context.Background()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	samples := []model.MetricSample{
		{EntityType: "hub", EntityID: 0, SampledAt: now.Add(-2 * time.Hour), Online: true, Load1: 0.5, CPUCount: 2, MemoryUsedBytes: 100, MemoryTotalBytes: 200, DiskUsedBytes: 300, DiskTotalBytes: 600, UptimeSeconds: 10},
		{EntityType: "hub", EntityID: 0, SampledAt: now.Add(-time.Hour), Online: true, Load1: 1.0, CPUCount: 2, MemoryUsedBytes: 150, MemoryTotalBytes: 200, DiskUsedBytes: 350, DiskTotalBytes: 600, UptimeSeconds: 3610},
		{EntityType: "hub", EntityID: 0, SampledAt: now, Online: true, Load1: 0.25, CPUCount: 2, MemoryUsedBytes: 120, MemoryTotalBytes: 200, DiskUsedBytes: 330, DiskTotalBytes: 600, UptimeSeconds: 7210},
		{EntityType: "node", EntityID: 7, SampledAt: now, Online: false, Load1: 0, CPUCount: 1, MemoryUsedBytes: 0, MemoryTotalBytes: 100, DiskUsedBytes: 0, DiskTotalBytes: 100, UptimeSeconds: 0},
	}
	for _, sample := range samples {
		if err := db.RecordMetricSample(ctx, sample); err != nil {
			t.Fatalf("record sample: %v", err)
		}
	}

	hub, err := db.ListMetricSamples(ctx, "hub", 0, now.Add(-3*time.Hour))
	if err != nil {
		t.Fatalf("list hub samples: %v", err)
	}
	if len(hub) != 3 {
		t.Fatalf("expected 3 hub samples, got %d", len(hub))
	}
	if !hub[0].SampledAt.Equal(samples[0].SampledAt) || hub[2].Load1 != 0.25 || hub[1].MemoryUsedBytes != 150 {
		t.Fatalf("hub samples out of order or corrupted: %+v", hub)
	}
	recent, err := db.ListMetricSamples(ctx, "hub", 0, now.Add(-90*time.Minute))
	if err != nil {
		t.Fatalf("list recent hub samples: %v", err)
	}
	if len(recent) != 2 {
		t.Fatalf("expected 2 recent hub samples, got %d", len(recent))
	}
	nodeSamples, err := db.ListMetricSamples(ctx, "node", 7, now.Add(-time.Hour))
	if err != nil {
		t.Fatalf("list node samples: %v", err)
	}
	if len(nodeSamples) != 1 || nodeSamples[0].Online {
		t.Fatalf("unexpected node samples: %+v", nodeSamples)
	}

	if err := db.PruneMetricSamples(ctx, now.Add(-90*time.Minute)); err != nil {
		t.Fatalf("prune samples: %v", err)
	}
	remaining, err := db.ListMetricSamples(ctx, "hub", 0, now.Add(-3*time.Hour))
	if err != nil {
		t.Fatalf("list after prune: %v", err)
	}
	if len(remaining) != 2 {
		t.Fatalf("expected 2 hub samples after prune, got %d", len(remaining))
	}
}
