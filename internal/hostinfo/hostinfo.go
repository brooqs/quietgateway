// Package hostinfo collects basic host metrics for the dashboard.
package hostinfo

// Metrics is a cross-platform snapshot of host resource usage.
type Metrics struct {
	Hostname         string  `json:"hostname"`
	OS               string  `json:"os"`
	Kernel           string  `json:"kernel"`
	Arch             string  `json:"arch"`
	UptimeSeconds    int64   `json:"uptimeSeconds"`
	Load1            float64 `json:"load1"`
	Load5            float64 `json:"load5"`
	Load15           float64 `json:"load15"`
	CPUCount         int     `json:"cpuCount"`
	MemoryTotalBytes uint64  `json:"memoryTotalBytes"`
	MemoryUsedBytes  uint64  `json:"memoryUsedBytes"`
	DiskTotalBytes   uint64  `json:"diskTotalBytes"`
	DiskUsedBytes    uint64  `json:"diskUsedBytes"`
}
