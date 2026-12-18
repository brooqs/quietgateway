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
	// Optional automatic tailnet enrollment. When both are set, Deploy
	// installs Tailscale if needed, joins the Headscale login server with
	// the preauth key (accepting advertised routes) and derives the node's
	// tailnet listen address from the resulting tailnet IP.
	PreAuthKey        string `json:"preAuthKey,omitempty"`
	LoginServer       string `json:"loginServer,omitempty"`
	TailscaleHostname string `json:"tailscaleHostname,omitempty"`
}

// PreflightResult summarizes a read-only SSH connectivity check.
type PreflightResult struct {
	HostKeyFingerprint string `json:"hostKeyFingerprint"`
	Architecture       string `json:"architecture"`
	ArchMatch          bool   `json:"archMatch"`
	NginxInstalled     bool   `json:"nginxInstalled"`
	TailscaleInstalled bool   `json:"tailscaleInstalled"`
	TailscaleIP        string `json:"tailscaleIP,omitempty"`
	CurlInstalled      bool   `json:"curlInstalled"`
}

// remoteExec is the small set of operations Deploy needs from an SSH
// connection. It is an interface so deploy logic can be tested without a
// real SSH server.
type remoteExec interface {
	Run(ctx context.Context, command string, stdin []byte) (string, error)
	Close() error
}

var dialRemote = func(ctx context.Context, host, user string, auth []ssh.AuthMethod, hostKeyCallback ssh.HostKeyCallback) (remoteExec, error) {
	dialer := net.Dialer{Timeout: 15 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, err
	}
	// Cancelling the context (for example a dashboard refresh timeout) must
	// tear down the handshake as well as the TCP connect.
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()
	clientConn, channels, requests, err := ssh.NewClientConn(conn, host, &ssh.ClientConfig{
		User:            user,
		Auth:            auth,
		HostKeyCallback: hostKeyCallback,
		Timeout:         15 * time.Second,
		// Prefer Ed25519 host keys so the stored fingerprint matches the key
		// most operators see with ssh-keyscan -t ed25519 and is stable across
		// connections even when a VPS publishes several host key types.
		HostKeyAlgorithms: []string{
			ssh.KeyAlgoED25519,
			ssh.KeyAlgoRSASHA512,
			ssh.KeyAlgoRSASHA256,
			ssh.KeyAlgoECDSA256,
			ssh.KeyAlgoECDSA384,
			ssh.KeyAlgoECDSA521,
			ssh.KeyAlgoRSA,
		},
	})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &sshRemote{client: ssh.NewClient(clientConn, channels, requests)}, nil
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

// connect validates the request, authenticates with the managed key (plus
// optional fallback credentials) and opens an SSH connection.
func (s *Service) connect(ctx context.Context, request *DeployRequest) (remoteExec, string, error) {
	if err := validateDeployRequest(request); err != nil {
		return nil, "", err
	}
	managedSigner, _, err := s.ensureManagementKey()
	if err != nil {
		return nil, "", err
	}
	auth, err := buildAuth(*request, managedSigner)
	if err != nil {
		return nil, "", err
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
			return nil, seenFingerprint, validationErrorf("unknown SSH host key %s; verify it and retry with acceptNewHostKey=true", hkErr.Fingerprint)
		}
		return nil, seenFingerprint, fmt.Errorf("SSH connection failed: %w", err)
	}
	return remote, seenFingerprint, nil
}

// Preflight performs a read-only SSH connectivity and requirements check.
func (s *Service) Preflight(ctx context.Context, request DeployRequest) (PreflightResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	remote, fingerprint, err := s.connect(ctx, &request)
	if err != nil {
		return PreflightResult{}, err
	}
	defer remote.Close()
	result := PreflightResult{HostKeyFingerprint: fingerprint}
	if output, err := remote.Run(ctx, "uname -m", nil); err != nil {
		return PreflightResult{}, fmt.Errorf("detect remote architecture: %w", err)
	} else {
		result.Architecture = mapArch(strings.TrimSpace(output))
		if result.Architecture == "" {
			result.Architecture = strings.TrimSpace(output)
		}
		result.ArchMatch = result.Architecture == runtime.GOARCH
	}
	check := func(command string) bool {
		output, err := remote.Run(ctx, command, nil)
		return err == nil && strings.TrimSpace(output) == "yes"
	}
	result.NginxInstalled = check("command -v nginx >/dev/null 2>&1 && echo yes || echo no")
	result.TailscaleInstalled = check("command -v tailscale >/dev/null 2>&1 && echo yes || echo no")
	result.CurlInstalled = check("command -v curl >/dev/null 2>&1 && echo yes || echo no")
	if result.TailscaleInstalled {
		if output, err := remote.Run(ctx, "timeout 5 tailscale ip -4 2>/dev/null | head -n1 || true", nil); err == nil {
			if ip := net.ParseIP(strings.TrimSpace(output)); ip != nil && ip.To4() != nil {
				result.TailscaleIP = ip.String()
			}
		}
	}
	return result, nil
}

// Deploy installs the hub binary as a QuietGateway node on the target VPS:
// optionally installs Tailscale and joins Headscale, uploads the binary,
// installs nginx if missing, writes the node token and node.env (tailnet
// listen address derived from the node URL / joined tailnet IP), installs
// the systemd unit, starts the service and verifies connectivity.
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
	binary, err := os.Executable()
	if err != nil {
		return model.EdgeNode{}, fmt.Errorf("locate quietgateway binary: %w", err)
	}
	binaryBytes, err := os.ReadFile(binary)
	if err != nil {
		return model.EdgeNode{}, fmt.Errorf("read quietgateway binary: %w", err)
	}
	remote, hostFingerprint, err := s.connect(ctx, &request)
	if err != nil {
		return model.EdgeNode{}, err
	}
	defer remote.Close()
	edgeNode.SSHHost = request.Host
	edgeNode.SSHPort = request.Port
	edgeNode.SSHUser = request.User
	if hostFingerprint != "" {
		edgeNode.SSHHostKey = hostFingerprint
	}
	if err := s.store.UpdateEdgeNode(ctx, edgeNode); err != nil {
		return model.EdgeNode{}, fmt.Errorf("persist edge node ssh metadata: %w", err)
	}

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

	if _, err := remote.Run(ctx, nginxInstallCommand, nil); err != nil {
		return model.EdgeNode{}, fmt.Errorf("install nginx on VPS: %w", err)
	}

	if request.PreAuthKey != "" || request.LoginServer != "" {
		if request.PreAuthKey == "" || request.LoginServer == "" {
			return model.EdgeNode{}, validationErrorf("both preAuthKey and loginServer are required for automatic tailnet enrollment")
		}
		if _, err := remote.Run(ctx, tailscaleInstallCommand, nil); err != nil {
			return model.EdgeNode{}, fmt.Errorf("install tailscale on VPS: %w", err)
		}
		hostname := sanitizeTailscaleHostname(request.TailscaleHostname, id)
		upCommand := "set -e; tailscale up --login-server " + shellQuote(request.LoginServer) +
			" --authkey " + shellQuote(request.PreAuthKey) +
			" --hostname " + shellQuote(hostname) + " --accept-routes"
		if output, err := remote.Run(ctx, upCommand, nil); err != nil {
			return model.EdgeNode{}, fmt.Errorf("tailscale up on VPS: %w (%s)", err, output)
		}
		tailnetIP, err := waitForTailnetIP(ctx, remote)
		if err != nil {
			return model.EdgeNode{}, err
		}
		port := nodeURLPort(edgeNode.URL, "8444")
		edgeNode.URL = "http://" + net.JoinHostPort(tailnetIP, port)
		if err := s.store.UpdateEdgeNode(ctx, edgeNode); err != nil {
			return model.EdgeNode{}, fmt.Errorf("persist edge node url: %w", err)
		}
	}

	listenAddr, err := nodeListenAddress(edgeNode.URL)
	if err != nil {
		return model.EdgeNode{}, err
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
	// Verify through the normal node API; Test takes the same mutex, so call
	// the status helper inline while still holding it.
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

const nginxInstallCommand = "set -e; command -v nginx >/dev/null 2>&1 || { if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx; else echo 'nginx is not installed and apt-get is unavailable' >&2; exit 1; fi; }"

const tailscaleInstallCommand = "set -e; command -v tailscale >/dev/null 2>&1 || { command -v curl >/dev/null 2>&1 || { DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates; }; curl -fsSL https://tailscale.com/install.sh | sh; }"

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func sanitizeTailscaleHostname(value string, id int64) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var b strings.Builder
	lastHyphen := false
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastHyphen = false
			continue
		}
		if !lastHyphen {
			b.WriteByte('-')
			lastHyphen = true
		}
	}
	result := strings.Trim(b.String(), "-")
	if len(result) > 63 {
		result = strings.Trim(result[:63], "-")
	}
	if result == "" {
		return "qg-edge-" + strconv.FormatInt(id, 10)
	}
	return result
}

func nodeURLPort(rawURL, fallback string) string {
	if parsed, err := url.Parse(rawURL); err == nil {
		if port := parsed.Port(); port != "" {
			return port
		}
	}
	return fallback
}

func waitForTailnetIP(ctx context.Context, remote remoteExec) (string, error) {
	var lastOutput string
	for attempt := 0; attempt < 15; attempt++ {
		output, err := remote.Run(ctx, "tailscale ip -4 2>/dev/null | head -n1 || true", nil)
		lastOutput = strings.TrimSpace(output)
		if ip := net.ParseIP(lastOutput); ip != nil && ip.To4() != nil {
			return ip.String(), nil
		}
		if err != nil {
			lastOutput = err.Error()
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return "", fmt.Errorf("tailnet did not assign an IPv4 address after tailscale up (%s)", lastOutput)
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
