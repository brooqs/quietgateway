package nodehub

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// NodeMetrics is the live host snapshot collected from an edge node over
// its managed SSH connection.
type NodeMetrics struct {
	Hostname         string    `json:"hostname"`
	OS               string    `json:"os"`
	Kernel           string    `json:"kernel"`
	UptimeSeconds    int64     `json:"uptimeSeconds"`
	Load1            float64   `json:"load1"`
	Load5            float64   `json:"load5"`
	Load15           float64   `json:"load15"`
	CPUCount         int       `json:"cpuCount"`
	MemoryTotalBytes uint64    `json:"memoryTotalBytes"`
	MemoryUsedBytes  uint64    `json:"memoryUsedBytes"`
	DiskTotalBytes   uint64    `json:"diskTotalBytes"`
	DiskUsedBytes    uint64    `json:"diskUsedBytes"`
	NginxActive      bool      `json:"nginxActive"`
	NodeActive       bool      `json:"nodeActive"`
	TailscaleIP      string    `json:"tailscaleIP,omitempty"`
	DockerContainers int       `json:"dockerContainers"`
	CollectedAt      time.Time `json:"collectedAt"`
}

const metricsScript = `set -u
hostname=$(hostname 2>/dev/null || true)
os=$(. /etc/os-release 2>/dev/null; printf '%s' "${PRETTY_NAME:-Linux}")
kernel=$(uname -r 2>/dev/null || true)
uptime=$(cut -d. -f1 /proc/uptime 2>/dev/null || echo 0)
loads=$(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null || echo "0 0 0")
cpus=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)
mem_total=$(awk '/^MemTotal:/{print $2*1024}' /proc/meminfo 2>/dev/null || echo 0)
mem_avail=$(awk '/^MemAvailable:/{print $2*1024}' /proc/meminfo 2>/dev/null || echo 0)
disk=$(df -B1 / 2>/dev/null | awk 'NR==2{print $2" "$3}')
nginx=$(systemctl is-active nginx 2>/dev/null || echo inactive)
node=$(systemctl is-active quietgateway-node 2>/dev/null || echo inactive)
tsip=$(command -v tailscale >/dev/null 2>&1 && timeout 5 tailscale ip -4 2>/dev/null | head -n1 || true)
docker=$(command -v docker >/dev/null 2>&1 && docker ps -q 2>/dev/null | wc -l || echo 0)
set -- $loads
printf 'hostname=%s\n' "$hostname"
printf 'os=%s\n' "$os"
printf 'kernel=%s\n' "$kernel"
printf 'uptime=%s\n' "$uptime"
printf 'load1=%s\n' "${1:-0}"
printf 'load5=%s\n' "${2:-0}"
printf 'load15=%s\n' "${3:-0}"
printf 'cpus=%s\n' "$cpus"
printf 'mem_total=%s\n' "$mem_total"
printf 'mem_avail=%s\n' "$mem_avail"
printf 'disk=%s\n' "$disk"
printf 'nginx=%s\n' "$nginx"
printf 'node=%s\n' "$node"
printf 'tailscale_ip=%s\n' "$tsip"
printf 'docker=%s\n' "$(echo "$docker" | tr -d ' ')"
`

// Metrics collects live metrics from an edge node using the stored SSH
// management host and the hub's managed Ed25519 key.
func (s *Service) Metrics(ctx context.Context, id int64) (NodeMetrics, error) {
	edgeNode, err := s.store.EdgeNodeByID(ctx, id)
	if err != nil {
		return NodeMetrics{}, err
	}
	if strings.TrimSpace(edgeNode.SSHHost) == "" || edgeNode.SSHPort <= 0 || strings.TrimSpace(edgeNode.SSHUser) == "" {
		return NodeMetrics{}, fmt.Errorf("SSH management access is not recorded for this node; run SSH deploy once")
	}
	s.mu.Lock()
	managedSigner, _, signerErr := s.ensureManagementKey()
	s.mu.Unlock()
	if signerErr != nil {
		return NodeMetrics{}, signerErr
	}
	expected := strings.TrimSpace(edgeNode.SSHHostKey)
	seen := ""
	hostKeyCallback := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		seen = ssh.FingerprintSHA256(key)
		if expected != "" && seen != expected {
			return fmt.Errorf("SSH host key mismatch: got %s, expected %s", seen, expected)
		}
		return nil
	}
	remote, err := dialRemote(ctx, net.JoinHostPort(edgeNode.SSHHost, strconv.Itoa(edgeNode.SSHPort)), edgeNode.SSHUser, []ssh.AuthMethod{ssh.PublicKeys(managedSigner)}, hostKeyCallback)
	if err != nil {
		return NodeMetrics{}, fmt.Errorf("SSH connection failed: %w", err)
	}
	defer remote.Close()
	output, err := remote.Run(ctx, metricsScript, nil)
	if err != nil {
		return NodeMetrics{}, fmt.Errorf("collect node metrics: %w", err)
	}
	values := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		if idx := strings.IndexByte(line, '='); idx > 0 {
			values[strings.TrimSpace(line[:idx])] = strings.TrimSpace(line[idx+1:])
		}
	}
	metrics := NodeMetrics{
		Hostname:    values["hostname"],
		OS:          values["os"],
		Kernel:      values["kernel"],
		NginxActive: values["nginx"] == "active",
		NodeActive:  values["node"] == "active",
		TailscaleIP: values["tailscale_ip"],
	}
	metrics.UptimeSeconds, _ = strconv.ParseInt(values["uptime"], 10, 64)
	metrics.Load1, _ = strconv.ParseFloat(values["load1"], 64)
	metrics.Load5, _ = strconv.ParseFloat(values["load5"], 64)
	metrics.Load15, _ = strconv.ParseFloat(values["load15"], 64)
	metrics.CPUCount, _ = strconv.Atoi(values["cpus"])
	metrics.MemoryTotalBytes, _ = strconv.ParseUint(values["mem_total"], 10, 64)
	available, _ := strconv.ParseUint(values["mem_avail"], 10, 64)
	if metrics.MemoryTotalBytes >= available {
		metrics.MemoryUsedBytes = metrics.MemoryTotalBytes - available
	}
	diskFields := strings.Fields(values["disk"])
	if len(diskFields) >= 2 {
		metrics.DiskTotalBytes, _ = strconv.ParseUint(diskFields[0], 10, 64)
		metrics.DiskUsedBytes, _ = strconv.ParseUint(diskFields[1], 10, 64)
	}
	metrics.DockerContainers, _ = strconv.Atoi(values["docker"])
	metrics.CollectedAt = time.Now().UTC()
	if expected == "" && seen != "" {
		// TOFU: remember the host key fingerprint for subsequent checks.
		edgeNode.SSHHostKey = seen
		_ = s.store.UpdateEdgeNode(ctx, edgeNode)
	}
	return metrics, nil
}
