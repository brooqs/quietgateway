package nodehub

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type fakeRemote struct {
	mu       sync.Mutex
	commands []string
	stdins   map[string][]byte
}

func (f *fakeRemote) Run(ctx context.Context, command string, stdin []byte) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commands = append(f.commands, command)
	if f.stdins == nil {
		f.stdins = map[string][]byte{}
	}
	if stdin != nil {
		f.stdins[command] = append([]byte(nil), stdin...)
	}
	switch {
	case strings.TrimSpace(command) == "uname -m":
		if runtime.GOARCH == "amd64" {
			return "x86_64", nil
		}
		return runtime.GOARCH, nil
	case strings.Contains(command, "command -v nginx"):
		return "yes", nil
	case strings.Contains(command, "command -v tailscale"):
		return "yes", nil
	case strings.Contains(command, "command -v curl"):
		return "yes", nil
	case strings.Contains(command, "tailscale ip -4"):
		return "100.64.0.77", nil
	}
	return "ok", nil
}

func (f *fakeRemote) Close() error { return nil }

func TestDeployInstallsNodeOverSSH(t *testing.T) {
	service, _, _ := newTestService(t)
	ctx := context.Background()

	var authHeader string
	nodeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version": "0.9.3-test", "hosts": 0, "lastError": "",
		})
	}))
	defer nodeServer.Close()

	edgeNode, token, err := service.Create(ctx, "do-vps", nodeServer.URL)
	if err != nil {
		t.Fatalf("create edge node: %v", err)
	}

	remote := &fakeRemote{}
	oldDial := dialRemote
	dialRemote = func(_ context.Context, host, user string, auth []ssh.AuthMethod, callback ssh.HostKeyCallback) (remoteExec, error) {
		if host != "203.0.113.10:2222" || user != "root" {
			t.Fatalf("unexpected SSH target %s user %s", host, user)
		}
		if len(auth) != 2 {
			t.Fatalf("expected managed key + password auth, got %d methods", len(auth))
		}
		key, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
		if err != nil {
			t.Fatalf("test signer: %v", err)
		}
		if err := callback("host", &net.TCPAddr{}, key.PublicKey()); err != nil {
			return nil, err
		}
		return remote, nil
	}
	t.Cleanup(func() { dialRemote = oldDial })

	updated, err := service.Deploy(ctx, edgeNode.ID, DeployRequest{
		Host: "203.0.113.10", Port: 2222, User: "root",
		Password: "secret", AcceptNewHostKey: true,
	})
	if err != nil {
		t.Fatalf("deploy: %v", err)
	}
	if updated.Version != "0.9.3-test" || updated.LastSeenAt == nil {
		t.Fatalf("deploy did not verify node status: %+v", updated)
	}
	if updated.SSHHost != "203.0.113.10" || updated.SSHPort != 2222 || updated.SSHUser != "root" || !strings.HasPrefix(updated.SSHHostKey, "SHA256:") {
		t.Fatalf("deploy did not persist SSH management metadata: %+v", updated)
	}
	if authHeader != "Bearer "+token {
		t.Fatalf("node status auth header = %q, want Bearer token", authHeader)
	}
	remote.mu.Lock()
	defer remote.mu.Unlock()
	var sawUnit, sawToken, sawEnv, sawBinary, sawSystemctl bool
	for _, command := range remote.commands {
		switch {
		case strings.Contains(command, "quietgateway-node.service"):
			sawUnit = true
			if !strings.Contains(string(remote.stdins[command]), "ExecStart=/usr/bin/quietgateway node") {
				t.Errorf("unit content missing node command: %s", remote.stdins[command])
			}
		case strings.Contains(command, "node-token"):
			sawToken = true
			if strings.TrimSpace(string(remote.stdins[command])) != token {
				t.Errorf("uploaded token mismatch")
			}
		case strings.Contains(command, "/etc/quietgateway/node.env"):
			sawEnv = true
			want := "QUIETGATEWAY_NODE_LISTEN=" + strings.TrimPrefix(nodeServer.URL, "http://") + "\n"
			if string(remote.stdins[command]) != want {
				t.Errorf("node.env = %q, want %q", remote.stdins[command], want)
			}
		case strings.Contains(command, "/tmp/quietgateway.node"):
			sawBinary = true
			if len(remote.stdins[command]) == 0 {
				t.Error("binary upload was empty")
			}
		case strings.Contains(command, "systemctl restart quietgateway-node"):
			sawSystemctl = true
		case strings.Contains(command, "apt-get"):
			// nginx install check ran
		}
	}
	if !sawUnit || !sawToken || !sawEnv || !sawBinary || !sawSystemctl {
		t.Fatalf("missing deploy steps: unit=%v token=%v env=%v binary=%v systemctl=%v", sawUnit, sawToken, sawEnv, sawBinary, sawSystemctl)
	}
}

func TestDeployUsesManagedEd25519KeyWithoutCredentials(t *testing.T) {
	service, _, dataDir := newTestService(t)
	ctx := context.Background()
	nodeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"version": "0.9.3-test"})
	}))
	defer nodeServer.Close()
	edgeNode, _, err := service.Create(ctx, "do-vps", nodeServer.URL)
	if err != nil {
		t.Fatalf("create edge node: %v", err)
	}
	publicKey, installCommand, err := service.SSHPublicKey(ctx, edgeNode.ID)
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	if !strings.HasPrefix(publicKey, "ssh-ed25519 ") {
		t.Fatalf("expected ed25519 public key, got %q", publicKey)
	}
	if !strings.Contains(installCommand, "authorized_keys") {
		t.Fatalf("install command missing authorized_keys: %q", installCommand)
	}
	keyInfo, err := os.Stat(filepath.Join(dataDir, "secrets", "edge-ssh-key"))
	if err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("ssh key file wrong: %v %v", keyInfo, err)
	}
	oldDial := dialRemote
	dialRemote = func(_ context.Context, host, user string, auth []ssh.AuthMethod, callback ssh.HostKeyCallback) (remoteExec, error) {
		if len(auth) != 1 {
			t.Fatalf("expected managed key auth only, got %d methods", len(auth))
		}
		return &fakeRemote{}, nil
	}
	t.Cleanup(func() { dialRemote = oldDial })
	updated, err := service.Deploy(ctx, edgeNode.ID, DeployRequest{Host: "203.0.113.10", User: "root", AcceptNewHostKey: true})
	if err != nil {
		t.Fatalf("deploy with managed key: %v", err)
	}
	if updated.Version != "0.9.3-test" {
		t.Fatalf("deploy did not verify node: %+v", updated)
	}
}

func TestDeployRejectsUnknownHostKeyWithoutOptIn(t *testing.T) {
	service, _, _ := newTestService(t)
	ctx := context.Background()
	edgeNode, _, err := service.Create(ctx, "do-vps", "http://127.0.0.1:8444")
	if err != nil {
		t.Fatalf("create edge node: %v", err)
	}
	oldDial := dialRemote
	dialRemote = func(_ context.Context, host, user string, auth []ssh.AuthMethod, callback ssh.HostKeyCallback) (remoteExec, error) {
		key, _ := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
		return nil, callback("host", &net.TCPAddr{}, key.PublicKey())
	}
	t.Cleanup(func() { dialRemote = oldDial })

	_, err = service.Deploy(ctx, edgeNode.ID, DeployRequest{Host: "203.0.113.10", User: "root", Password: "secret"})
	if err == nil || !IsValidationError(err) {
		t.Fatalf("unknown host key must be a validation error, got %v", err)
	}
	if !strings.Contains(err.Error(), "unknown SSH host key") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestPreflightReportsRemoteCapabilities(t *testing.T) {
	service, _, _ := newTestService(t)
	oldDial := dialRemote
	dialRemote = func(_ context.Context, host, user string, auth []ssh.AuthMethod, callback ssh.HostKeyCallback) (remoteExec, error) {
		key, _ := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
		if err := callback("host", &net.TCPAddr{}, key.PublicKey()); err != nil {
			return nil, err
		}
		return &fakeRemote{}, nil
	}
	t.Cleanup(func() { dialRemote = oldDial })
	result, err := service.Preflight(context.Background(), DeployRequest{
		Host: "203.0.113.10", User: "root", AcceptNewHostKey: true,
	})
	if err != nil {
		t.Fatalf("preflight: %v", err)
	}
	if !result.ArchMatch || !result.NginxInstalled || !result.TailscaleInstalled || !result.CurlInstalled {
		t.Fatalf("unexpected preflight result: %+v", result)
	}
	if result.TailscaleIP != "100.64.0.77" {
		t.Fatalf("unexpected tailscale ip: %q", result.TailscaleIP)
	}
	if result.HostKeyFingerprint == "" {
		t.Fatal("host key fingerprint must be reported")
	}
}

func TestTailscaleHostnameAndPortHelpers(t *testing.T) {
	if got := sanitizeTailscaleHostname("Do VPS #1", 5); got != "do-vps-1" {
		t.Fatalf("sanitize hostname = %q", got)
	}
	if got := sanitizeTailscaleHostname("", 5); got != "qg-edge-5" {
		t.Fatalf("fallback hostname = %q", got)
	}
	if got := nodeURLPort("http://100.64.0.6:9444", "8444"); got != "9444" {
		t.Fatalf("nodeURLPort = %q", got)
	}
	if got := nodeURLPort("not a url", "8444"); got != "8444" {
		t.Fatalf("nodeURLPort fallback = %q", got)
	}
}

func TestDeployValidatesRequestAndListenAddress(t *testing.T) {
	service, _, _ := newTestService(t)
	ctx := context.Background()
	edgeNode, _, err := service.Create(ctx, "do-vps", "http://203.0.113.10:8444")
	if err != nil {
		t.Fatalf("create edge node: %v", err)
	}
	for _, req := range []DeployRequest{
		{Host: "", User: "root", Password: "x"},
		{Host: "203.0.113.10", User: "", Password: "x"},
		{Host: "203.0.113.10", User: "root"},
		{Host: "203.0.113.10", User: "root", PrivateKey: "not-a-key"},
	} {
		if _, err := service.Deploy(ctx, edgeNode.ID, req); err == nil {
			t.Fatalf("request must be rejected: %+v", req)
		}
	}
	if _, err := nodeListenAddress("http://example.com:8444"); err == nil {
		t.Fatal("hostname node URL must be rejected for listen address")
	}
	if addr, err := nodeListenAddress("http://100.64.0.6:8444/"); err != nil || addr != "100.64.0.6:8444" {
		t.Fatalf("unexpected listen address: %q %v", addr, err)
	}
	_ = time.Second
}
