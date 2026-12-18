package nodehub

import (
	"context"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

type metricsRemote struct{}

func (m *metricsRemote) Run(_ context.Context, command string, _ []byte) (string, error) {
	if !strings.Contains(command, "hostname=$") {
		return "", nil
	}
	return strings.Join([]string{
		"hostname=edge-1",
		"os=Debian GNU/Linux 12 (bookworm)",
		"kernel=6.1.0-13-amd64",
		"uptime=93784",
		"load1=0.42",
		"load5=0.31",
		"load15=0.20",
		"cpus=2",
		"mem_total=2147483648",
		"mem_avail=1073741824",
		"disk=10737418240 5368709120",
		"nginx=active",
		"node=active",
		"tailscale_ip=100.64.0.11",
		"docker=2",
	}, "\n"), nil
}

func (m *metricsRemote) Close() error { return nil }

func TestMetricsCollectsEdgeNodeSnapshotOverManagedSSH(t *testing.T) {
	service, _, _ := newTestService(t)
	ctx := context.Background()
	edgeNode, _, err := service.Create(ctx, "do-test", "http://100.64.0.11:8444")
	if err != nil {
		t.Fatalf("create edge node: %v", err)
	}
	if _, err := service.Metrics(ctx, edgeNode.ID); err == nil || !strings.Contains(err.Error(), "SSH management access is not recorded") {
		t.Fatalf("expected missing SSH metadata error, got %v", err)
	}
	edgeNode.SSHHost = "203.0.113.10"
	edgeNode.SSHPort = 22
	edgeNode.SSHUser = "root"
	edgeNode.SSHHostKey = "SHA256:test"
	if err := service.store.UpdateEdgeNode(ctx, edgeNode); err != nil {
		t.Fatalf("persist ssh metadata: %v", err)
	}

	oldDial := dialRemote
	dialRemote = func(_ context.Context, host, user string, auth []ssh.AuthMethod, callback ssh.HostKeyCallback) (remoteExec, error) {
		if host != "203.0.113.10:22" || user != "root" {
			t.Fatalf("unexpected SSH target %s user %s", host, user)
		}
		if len(auth) != 1 {
			t.Fatalf("expected managed key auth, got %d methods", len(auth))
		}
		return &metricsRemote{}, nil
	}
	t.Cleanup(func() { dialRemote = oldDial })

	metrics, err := service.Metrics(ctx, edgeNode.ID)
	if err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	if metrics.Hostname != "edge-1" || metrics.OS != "Debian GNU/Linux 12 (bookworm)" || metrics.Kernel != "6.1.0-13-amd64" {
		t.Fatalf("unexpected identity metrics: %+v", metrics)
	}
	if metrics.UptimeSeconds != 93784 || metrics.CPUCount != 2 || metrics.Load1 != 0.42 {
		t.Fatalf("unexpected load/uptime metrics: %+v", metrics)
	}
	if metrics.MemoryTotalBytes != 2147483648 || metrics.MemoryUsedBytes != 1073741824 {
		t.Fatalf("unexpected memory metrics: %+v", metrics)
	}
	if metrics.DiskTotalBytes != 10737418240 || metrics.DiskUsedBytes != 5368709120 {
		t.Fatalf("unexpected disk metrics: %+v", metrics)
	}
	if !metrics.NginxActive || !metrics.NodeActive || metrics.TailscaleIP != "100.64.0.11" || metrics.DockerContainers != 2 {
		t.Fatalf("unexpected service metrics: %+v", metrics)
	}
	if metrics.CollectedAt.IsZero() {
		t.Fatal("collectedAt must be set")
	}
}
