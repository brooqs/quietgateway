package nodehub

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/brooqs/quietgateway/internal/model"
)

// DeployRequest carries transient SSH credentials for installing a node
// agent on a VPS. Credentials are never persisted or logged.
type DeployRequest struct {
	Host               string `json:"host"`
	Port               int    `json:"port"`
	User               string `json:"user"`
	Password           string `json:"password"`
	PrivateKey         string `json:"privateKey"`
	HostKeyFingerprint string `json:"hostKeyFingerprint"`
	AcceptNewHostKey   bool   `json:"acceptNewHostKey"`
}

// remoteExec is the small set of operations Deploy needs from an SSH
// connection. It is an interface so deploy logic can be tested without a
// real SSH server.
type remoteExec interface {
	Run(ctx context.Context, command string, stdin []byte) (string, error)
	Close() error
}

var dialRemote = func(_ context.Context, host, user string, auth []ssh.AuthMethod, hostKeyCallback ssh.HostKeyCallback) (remoteExec, error) {
	client, err := ssh.Dial("tcp", host, &ssh.ClientConfig{
		User:            user,
		Auth:            auth,
		HostKeyCallback: hostKeyCallback,
		Timeout:         15 * time.Second,
	})
	if err != nil {
		return nil, err
	}
	return &sshRemote{client: client}, nil
}

type sshRemote struct {
	client *ssh.Client
}

func (r *sshRemote) Run(ctx context.Context, command string, stdin []byte) (string, error) {
	session, err := r.client.NewSession()
	if err != nil {
		return "", fmt.Errorf("open ssh session: %w", err)
	}
	defer session.Close()
	if stdin != nil {
		session.Stdin = bytes.NewReader(stdin)
	}
	type result struct {
		output []byte
		err    error
	}
	done := make(chan result, 1)
	go func() {
		output, err := session.CombinedOutput(command)
		done <- result{output: output, err: err}
	}()
	select {
	case <-ctx.Done():
		_ = session.Close()
		return "", ctx.Err()
	case res := <-done:
		text := strings.TrimSpace(string(res.output))
		if len(text) > 2000 {
			text = text[len(text)-2000:]
		}
		if res.err != nil {
			if text == "" {
				return "", res.err
			}
			return text, fmt.Errorf("%w: %s", res.err, text)
		}
		return text, nil
	}
}

func (r *sshRemote) Close() error {
	return r.client.Close()
}

func validateDeployRequest(req *DeployRequest) error {
	req.Host = strings.TrimSpace(req.Host)
	req.User = strings.TrimSpace(req.User)
	req.HostKeyFingerprint = strings.TrimSpace(req.HostKeyFingerprint)
	if req.Host == "" || strings.ContainsAny(req.Host, " \t\r\n/") {
		return validationErrorf("SSH host is required")
	}
	if req.Port == 0 {
		req.Port = 22
	}
	if req.Port < 1 || req.Port > 65535 {
		return validationErrorf("SSH port must be between 1 and 65535")
	}
	if req.User == "" || strings.ContainsAny(req.User, " \t\r\n") {
		return validationErrorf("SSH user is required")
	}
	if req.PrivateKey != "" {
		if _, err := ssh.ParsePrivateKey([]byte(req.PrivateKey)); err != nil {
			return validationErrorf("SSH private key is invalid: %v", err)
		}
	}
	return nil
}

func buildAuth(req DeployRequest, managedSigner ssh.Signer) ([]ssh.AuthMethod, error) {
	methods := make([]ssh.AuthMethod, 0, 3)
	if managedSigner != nil {
		methods = append(methods, ssh.PublicKeys(managedSigner))
	}
	if strings.TrimSpace(req.PrivateKey) != "" {
		signer, err := ssh.ParsePrivateKey([]byte(req.PrivateKey))
		if err != nil {
			return nil, validationErrorf("SSH private key is invalid: %v", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if req.Password != "" {
		methods = append(methods, ssh.Password(req.Password))
	}
	return methods, nil
}

type hostKeyError struct {
	Fingerprint string
}

func (e *hostKeyError) Error() string {
	return "unknown SSH host key SHA256:" + strings.TrimPrefix(e.Fingerprint, "SHA256:")
}

// Deploy installs the hub binary as a QuietGateway node on the target VPS:
// uploads the binary, installs nginx if missing, writes the node token and
// node.env (tailnet listen address derived from the registered node URL),
// installs the systemd unit, starts the service and verifies connectivity.
func (s *Service) Deploy(ctx context.Context, id int64, request DeployRequest) (model.EdgeNode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	edgeNode, err := s.store.EdgeNodeByID(ctx, id)
	if err != nil {
		return model.EdgeNode{}, err
	}
	token, err := s.readToken(id)
	if err != nil {
		return model.EdgeNode{}, err
	}
	if err := validateDeployRequest(&request); err != nil {
		return model.EdgeNode{}, err
	}
	listenAddr, err := nodeListenAddress(edgeNode.URL)
	if err != nil {
		return model.EdgeNode{}, err
	}
	binary, err := os.Executable()
	if err != nil {
		return model.EdgeNode{}, fmt.Errorf("locate quietgateway binary: %w", err)
	}
	binaryBytes, err := os.ReadFile(binary)
	if err != nil {
		return model.EdgeNode{}, fmt.Errorf("read quietgateway binary: %w", err)
	}
	managedSigner, _, err := s.ensureManagementKey()
	if err != nil {
		return model.EdgeNode{}, err
	}
	auth, err := buildAuth(request, managedSigner)
	if err != nil {
		return model.EdgeNode{}, err
	}
	fingerprintExpected := strings.TrimSpace(request.HostKeyFingerprint)
	var seenFingerprint string
	hostKeyCallback := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		seenFingerprint = ssh.FingerprintSHA256(key)
		if fingerprintExpected != "" {
			if seenFingerprint != fingerprintExpected {
				return fmt.Errorf("SSH host key mismatch: got %s, expected %s", seenFingerprint, fingerprintExpected)
			}
			return nil
		}
		if request.AcceptNewHostKey {
			return nil
		}
		return &hostKeyError{Fingerprint: seenFingerprint}
	}
	remote, err := dialRemote(ctx, net.JoinHostPort(request.Host, strconv.Itoa(request.Port)), request.User, auth, hostKeyCallback)
	if err != nil {
		var hkErr *hostKeyError
		if errors.As(err, &hkErr) {
			return model.EdgeNode{}, validationErrorf("unknown SSH host key %s; verify it and retry with acceptNewHostKey=true", hkErr.Fingerprint)
		}
		return model.EdgeNode{}, fmt.Errorf("SSH connection failed: %w", err)
	}
	defer remote.Close()

	archOutput, err := remote.Run(ctx, "uname -m", nil)
	if err != nil {
		return model.EdgeNode{}, fmt.Errorf("detect remote architecture: %w", err)
	}
	remoteArch := mapArch(strings.TrimSpace(archOutput))
	if remoteArch == "" {
		return model.EdgeNode{}, fmt.Errorf("unsupported remote architecture %q", strings.TrimSpace(archOutput))
	}
	if remoteArch != runtime.GOARCH {
		return model.EdgeNode{}, validationErrorf("remote architecture %s does not match this hub binary (%s); deploy the matching QuietGateway build on the VPS", remoteArch, runtime.GOARCH)
	}

	if _, err := remote.Run(ctx, "set -e; command -v nginx >/dev/null 2>&1 || { if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx; else echo 'nginx is not installed and apt-get is unavailable' >&2; exit 1; fi; }", nil); err != nil {
		return model.EdgeNode{}, fmt.Errorf("install nginx on VPS: %w", err)
	}
	if _, err := remote.Run(ctx, "set -e; mkdir -p /tmp; cat > /tmp/quietgateway.node; chmod 0755 /tmp/quietgateway.node; install -m 0755 /tmp/quietgateway.node /usr/bin/quietgateway; rm -f /tmp/quietgateway.node", binaryBytes); err != nil {
		return model.EdgeNode{}, fmt.Errorf("upload quietgateway binary: %w", err)
	}
	if _, err := remote.Run(ctx, "set -e; mkdir -p /etc/quietgateway /var/lib/quietgateway-node/secrets; umask 077; cat > /var/lib/quietgateway-node/secrets/node-token", []byte(token+"\n")); err != nil {
		return model.EdgeNode{}, fmt.Errorf("write node token: %w", err)
	}
	envContent := "QUIETGATEWAY_NODE_LISTEN=" + listenAddr + "\n"
	if _, err := remote.Run(ctx, "set -e; cat > /etc/quietgateway/node.env", []byte(envContent)); err != nil {
		return model.EdgeNode{}, fmt.Errorf("write node environment: %w", err)
	}
	if _, err := remote.Run(ctx, "set -e; cat > /etc/systemd/system/quietgateway-node.service", []byte(nodeUnit)); err != nil {
		return model.EdgeNode{}, fmt.Errorf("write node systemd unit: %w", err)
	}
	if _, err := remote.Run(ctx, "set -e; systemctl daemon-reload; systemctl enable quietgateway-node >/dev/null; systemctl restart quietgateway-node; sleep 1; systemctl is-active quietgateway-node; nginx -t >/dev/null 2>&1 || true", nil); err != nil {
		return model.EdgeNode{}, fmt.Errorf("start node service: %w", err)
	}
	// Verify through the normal node API; unlock is not needed because Test
	// takes the same mutex, so perform the status call inline here.
	testCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err := s.testNodeLocked(testCtx, edgeNode, token); err != nil {
		return model.EdgeNode{}, fmt.Errorf("node deployed but not reachable at %s: %w", edgeNode.URL, err)
	}
	updated, err := s.store.EdgeNodeByID(ctx, id)
	if err != nil {
		return model.EdgeNode{}, err
	}
	return updated, nil
}

func (s *Service) testNodeLocked(ctx context.Context, edgeNode model.EdgeNode, token string) error {
	var status nodeStatusResponse
	if err := s.callNode(ctx, "GET", edgeNode.URL+"/api/node/status", token, nil, &status); err != nil {
		return err
	}
	now := time.Now().UTC()
	edgeNode.LastSeenAt = &now
	edgeNode.Version = status.Version
	edgeNode.LastError = ""
	if err := s.store.UpdateEdgeNode(ctx, edgeNode); err != nil {
		return fmt.Errorf("persist edge node status: %w", err)
	}
	return nil
}

const nodeUnit = `[Unit]
Description=QuietGateway edge node agent
Documentation=https://github.com/brooqs/quietgateway
After=network-online.target nginx.service
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
EnvironmentFile=-/etc/quietgateway/node.env
ExecStart=/usr/bin/quietgateway node --data-dir /var/lib/quietgateway-node
Restart=on-failure
RestartSec=5s
StateDirectory=quietgateway-node
StateDirectoryMode=0750
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true

[Install]
WantedBy=multi-user.target
`

func mapArch(output string) string {
	switch strings.ToLower(strings.TrimSpace(output)) {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	}
	return ""
}

func nodeListenAddress(rawURL string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return "", validationErrorf("edge node URL is invalid")
	}
	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		if parsed.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	if net.ParseIP(host) == nil {
		return "", validationErrorf("node URL host must be the VPS tailnet IP address (for example http://100.64.0.6:8444)")
	}
	return net.JoinHostPort(host, port), nil
}
