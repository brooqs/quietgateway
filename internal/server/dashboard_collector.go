package server

import (
	"context"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
)

// StartDashboardCollector starts the background dashboard collector. It
// gathers a snapshot immediately and then refreshes the live cache every
// 15 seconds, records one history sample per minute and prunes samples older
// than the 7-day retention window.
func (s *Server) StartDashboardCollector(ctx context.Context) {
	s.dashboard.startOnce.Do(func() {
		go s.runDashboardCollector(ctx)
	})
}

func (s *Server) runDashboardCollector(ctx context.Context) {
	initialCtx, cancel := context.WithTimeout(ctx, dashboardTimeout)
	snapshot := s.collectDashboard(initialCtx)
	cancel()
	if ctx.Err() != nil {
		return
	}
	s.recordDashboardHistory(ctx, snapshot)
	s.pruneDashboardHistory(ctx)

	refreshTicker := time.NewTicker(dashboardRefreshInterval)
	historyTicker := time.NewTicker(dashboardHistoryInterval)
	pruneTicker := time.NewTicker(time.Hour)
	defer refreshTicker.Stop()
	defer historyTicker.Stop()
	defer pruneTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-refreshTicker.C:
			refreshCtx, cancel := context.WithTimeout(ctx, dashboardTimeout)
			s.collectDashboard(refreshCtx)
			cancel()
		case <-historyTicker.C:
			if current := s.cachedDashboard(); current != nil {
				s.recordDashboardHistory(ctx, current)
			}
		case <-pruneTicker.C:
			s.pruneDashboardHistory(ctx)
		}
	}
}

func (s *Server) recordDashboardHistory(ctx context.Context, snapshot *dashboardResponse) {
	if snapshot == nil || s.store == nil {
		return
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	samples := make([]model.MetricSample, 0, len(snapshot.Nodes)+1)
	sampledAt := snapshot.GeneratedAt
	if sampledAt.IsZero() {
		sampledAt = time.Now().UTC()
	}
	samples = append(samples, model.MetricSample{
		EntityType:       "hub",
		EntityID:         0,
		SampledAt:        sampledAt,
		Online:           true,
		Load1:            snapshot.Hub.Load1,
		CPUCount:         snapshot.Hub.CPUCount,
		MemoryUsedBytes:  snapshot.Hub.MemoryUsedBytes,
		MemoryTotalBytes: snapshot.Hub.MemoryTotalBytes,
		DiskUsedBytes:    snapshot.Hub.DiskUsedBytes,
		DiskTotalBytes:   snapshot.Hub.DiskTotalBytes,
		UptimeSeconds:    snapshot.Hub.UptimeSeconds,
	})
	for _, node := range snapshot.Nodes {
		sample := model.MetricSample{
			EntityType: "node",
			EntityID:   node.ID,
			SampledAt:  sampledAt,
			Online:     node.Online,
		}
		if node.Metrics != nil {
			sample.Load1 = node.Metrics.Load1
			sample.CPUCount = node.Metrics.CPUCount
			sample.MemoryUsedBytes = node.Metrics.MemoryUsedBytes
			sample.MemoryTotalBytes = node.Metrics.MemoryTotalBytes
			sample.DiskUsedBytes = node.Metrics.DiskUsedBytes
			sample.DiskTotalBytes = node.Metrics.DiskTotalBytes
			sample.UptimeSeconds = node.Metrics.UptimeSeconds
		}
		samples = append(samples, sample)
	}
	for _, sample := range samples {
		if err := s.store.RecordMetricSample(writeCtx, sample); err != nil {
			s.logger.Warn("record dashboard history sample", "entity", sample.EntityType, "id", sample.EntityID, "error", err)
			return
		}
	}
}

func (s *Server) pruneDashboardHistory(ctx context.Context) {
	if s.store == nil {
		return
	}
	pruneCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.store.PruneMetricSamples(pruneCtx, time.Now().UTC().Add(-dashboardHistoryRetention)); err != nil {
		s.logger.Warn("prune dashboard history", "error", err)
	}
}
