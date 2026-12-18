package server

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/brooqs/quietgateway/internal/store/sqlite"
)

func TestDashboardCollectorPublishesSnapshotAndHistory(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	database, err := sqlite.Open(dataDir)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	if err := database.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	app := New(Options{
		Store:   database,
		Logger:  logger,
		DataDir: dataDir,
		Version: "collector-test",
	})
	collectorCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	app.StartDashboardCollector(collectorCtx)

	deadline := time.Now().Add(5 * time.Second)
	for {
		snapshot := app.cachedDashboard()
		if snapshot != nil {
			if snapshot.Version != "collector-test" {
				t.Fatalf("snapshot version = %q", snapshot.Version)
			}
			samples, err := database.ListMetricSamples(ctx, "hub", 0, time.Now().UTC().Add(-time.Hour))
			if err != nil {
				t.Fatalf("list metric samples: %v", err)
			}
			if len(samples) == 0 {
				time.Sleep(25 * time.Millisecond)
				if time.Now().After(deadline) {
					t.Fatal("collector did not record hub history sample")
				}
				continue
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("collector did not publish a dashboard snapshot")
		}
		time.Sleep(25 * time.Millisecond)
	}
}
