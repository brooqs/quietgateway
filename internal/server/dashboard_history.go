package server

import (
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/store"
)

type dashboardHistoryResponse struct {
	Target         string                  `json:"target"`
	Name           string                  `json:"name"`
	Hours          int                     `json:"hours"`
	RetentionHours int                     `json:"retentionHours"`
	GeneratedAt    time.Time               `json:"generatedAt"`
	Points         []dashboardHistoryPoint `json:"points"`
}

type dashboardHistoryPoint struct {
	Time          time.Time `json:"time"`
	Online        bool      `json:"online"`
	Load1         float64   `json:"load1"`
	CPUCount      int       `json:"cpuCount"`
	CPUPercent    float64   `json:"cpuPercent"`
	MemoryPercent float64   `json:"memoryPercent"`
	DiskPercent   float64   `json:"diskPercent"`
}

func (s *Server) handleDashboardHistory(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	entityType := "hub"
	entityID := int64(0)
	name := "hub"
	if strings.EqualFold(target, "hub") || target == "" {
		target = "hub"
		if snapshot := s.cachedDashboard(); snapshot != nil && snapshot.Hub.Hostname != "" {
			name = snapshot.Hub.Hostname
		}
	} else {
		parsedID, err := strconv.ParseInt(target, 10, 64)
		if err != nil || parsedID <= 0 {
			writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", "History target must be hub or an edge node id.")
			return
		}
		edgeNode, err := s.store.EdgeNodeByID(r.Context(), parsedID)
		if errors.Is(err, store.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "not_found", "Edge node not found.")
			return
		}
		if err != nil {
			s.internalError(w, "load edge node for history", err)
			return
		}
		entityType = "node"
		entityID = edgeNode.ID
		name = edgeNode.Name
		target = strconv.FormatInt(edgeNode.ID, 10)
	}

	hours := 24
	if raw := strings.TrimSpace(r.URL.Query().Get("hours")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 168 {
			writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", "History hours must be between 1 and 168.")
			return
		}
		hours = parsed
	}
	now := time.Now().UTC()
	since := now.Add(-time.Duration(hours) * time.Hour)
	samples, err := s.store.ListMetricSamples(r.Context(), entityType, entityID, since)
	if err != nil {
		s.internalError(w, "list metric samples", err)
		return
	}
	points := buildHistoryPoints(samples, dashboardHistoryMaxPoints)
	writeJSON(w, http.StatusOK, dashboardHistoryResponse{
		Target:         target,
		Name:           name,
		Hours:          hours,
		RetentionHours: int(dashboardHistoryRetention / time.Hour),
		GeneratedAt:    now,
		Points:         points,
	})
}

func buildHistoryPoints(samples []model.MetricSample, maxPoints int) []dashboardHistoryPoint {
	points := make([]dashboardHistoryPoint, 0, len(samples))
	for _, sample := range samples {
		points = append(points, historyPoint(sample))
	}
	if maxPoints <= 0 || len(points) <= maxPoints {
		return points
	}
	bucketSize := (len(points) + maxPoints - 1) / maxPoints
	downsampled := make([]dashboardHistoryPoint, 0, (len(points)+bucketSize-1)/bucketSize)
	for start := 0; start < len(points); start += bucketSize {
		end := start + bucketSize
		if end > len(points) {
			end = len(points)
		}
		count := float64(end - start)
		var load1, cpuPercent, memoryPercent, diskPercent float64
		online := true
		for _, point := range points[start:end] {
			load1 += point.Load1
			cpuPercent += point.CPUPercent
			memoryPercent += point.MemoryPercent
			diskPercent += point.DiskPercent
			if !point.Online {
				online = false
			}
		}
		last := points[end-1]
		downsampled = append(downsampled, dashboardHistoryPoint{
			Time:          last.Time,
			Online:        online,
			Load1:         roundHistory(load1/count, 2),
			CPUCount:      last.CPUCount,
			CPUPercent:    roundHistory(cpuPercent/count, 1),
			MemoryPercent: roundHistory(memoryPercent/count, 1),
			DiskPercent:   roundHistory(diskPercent/count, 1),
		})
	}
	return downsampled
}

func historyPoint(sample model.MetricSample) dashboardHistoryPoint {
	cpuPercent := 0.0
	if sample.CPUCount > 0 {
		cpuPercent = clampPercent(sample.Load1 / float64(sample.CPUCount) * 100)
	}
	return dashboardHistoryPoint{
		Time:          sample.SampledAt.UTC(),
		Online:        sample.Online,
		Load1:         sample.Load1,
		CPUCount:      sample.CPUCount,
		CPUPercent:    roundHistory(cpuPercent, 1),
		MemoryPercent: roundHistory(ratioPercent(sample.MemoryUsedBytes, sample.MemoryTotalBytes), 1),
		DiskPercent:   roundHistory(ratioPercent(sample.DiskUsedBytes, sample.DiskTotalBytes), 1),
	}
}

func ratioPercent(used, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return clampPercent(float64(used) / float64(total) * 100)
}

func clampPercent(value float64) float64 {
	if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
		return 0
	}
	if value > 100 {
		return 100
	}
	return value
}

func roundHistory(value float64, places int) float64 {
	factor := math.Pow(10, float64(places))
	return math.Round(value*factor) / factor
}
