package nginx

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/template"
	"time"

	"github.com/brooqs/npm-go/internal/model"
)

const generatedFileName = "npm-go.conf"

// Manager renders, validates and reloads the local Nginx configuration.
type Manager struct {
	binary     string
	mainConfig string
	includeDir string
	enabled    bool
}

// New creates an Nginx configuration manager.
func New(binary, mainConfig, includeDir string, enabled bool) *Manager {
	return &Manager{
		binary:     binary,
		mainConfig: mainConfig,
		includeDir: includeDir,
		enabled:    enabled,
	}
}

// Status describes the local Nginx integration.
type Status struct {
	Managed         bool   `json:"managed"`
	BinaryAvailable bool   `json:"binaryAvailable"`
	MainConfig      string `json:"mainConfig"`
	GeneratedConfig string `json:"generatedConfig"`
	GeneratedExists bool   `json:"generatedExists"`
}

// Status returns the current Nginx integration status.
func (m *Manager) Status() Status {
	_, err := exec.LookPath(m.binary)
	generated := m.generatedPath()
	_, statErr := os.Stat(generated)
	return Status{
		Managed:         m.enabled,
		BinaryAvailable: err == nil,
		MainConfig:      m.mainConfig,
		GeneratedConfig: generated,
		GeneratedExists: statErr == nil,
	}
}

// Apply renders all enabled proxy hosts, validates the resulting Nginx
// configuration and reloads Nginx when the configuration is valid.
func (m *Manager) Apply(ctx context.Context, hosts []model.ProxyHost) error {
	if !m.enabled {
		return nil
	}

	content, err := Render(hosts)
	if err != nil {
		return fmt.Errorf("render nginx configuration: %w", err)
	}
	previous, err := m.writeGenerated(content)
	if err != nil {
		return err
	}

	testCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if output, err := m.test(testCtx); err != nil {
		if restoreErr := m.restoreGenerated(previous); restoreErr != nil {
			return fmt.Errorf("nginx configuration test failed: %w: %s; restore previous configuration: %v", err, strings.TrimSpace(output), restoreErr)
		}
		return fmt.Errorf("nginx configuration test failed: %w: %s", err, strings.TrimSpace(output))
	}

	reloadCtx, cancelReload := context.WithTimeout(ctx, 15*time.Second)
	defer cancelReload()
	if output, err := m.reload(reloadCtx); err != nil {
		return fmt.Errorf("nginx reload failed: %w: %s", err, strings.TrimSpace(output))
	}
	return nil
}

// Render creates a deterministic Nginx configuration for the supplied hosts.
func Render(hosts []model.ProxyHost) ([]byte, error) {
	tmpl, err := template.New("nginx").Funcs(template.FuncMap{
		"join": strings.Join,
		"address": func(host string, port int) string {
			return net.JoinHostPort(host, fmt.Sprintf("%d", port))
		},
	}).Parse(configTemplate)
	if err != nil {
		return nil, fmt.Errorf("parse nginx template: %w", err)
	}

	enabledHosts := make([]model.ProxyHost, 0, len(hosts))
	for _, host := range hosts {
		if host.Enabled {
			enabledHosts = append(enabledHosts, host)
		}
	}

	var output bytes.Buffer
	if err := tmpl.Execute(&output, enabledHosts); err != nil {
		return nil, fmt.Errorf("execute nginx template: %w", err)
	}
	return output.Bytes(), nil
}

type generatedSnapshot struct {
	content []byte
	existed bool
}

func (m *Manager) writeGenerated(content []byte) (generatedSnapshot, error) {
	if err := os.MkdirAll(m.includeDir, 0o750); err != nil {
		return generatedSnapshot{}, fmt.Errorf("create nginx include directory: %w", err)
	}

	path := m.generatedPath()
	previous, err := os.ReadFile(path)
	snapshot := generatedSnapshot{content: previous, existed: err == nil}
	if err != nil && !os.IsNotExist(err) {
		return generatedSnapshot{}, fmt.Errorf("read previous nginx configuration: %w", err)
	}
	if err := writeFileAtomic(path, content); err != nil {
		return generatedSnapshot{}, err
	}
	return snapshot, nil
}

func (m *Manager) restoreGenerated(snapshot generatedSnapshot) error {
	path := m.generatedPath()
	if !snapshot.existed {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove invalid nginx configuration: %w", err)
		}
		return nil
	}
	return writeFileAtomic(path, snapshot.content)
}

func writeFileAtomic(path string, content []byte) error {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".npm-go-*.conf")
	if err != nil {
		return fmt.Errorf("create temporary nginx configuration: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)

	if err := temporary.Chmod(0o640); err != nil {
		temporary.Close()
		return fmt.Errorf("set nginx configuration permissions: %w", err)
	}
	if _, err := temporary.Write(content); err != nil {
		temporary.Close()
		return fmt.Errorf("write temporary nginx configuration: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return fmt.Errorf("sync temporary nginx configuration: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary nginx configuration: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("replace nginx configuration: %w", err)
	}
	return nil
}

func (m *Manager) test(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, m.binary, "-t", "-c", m.mainConfig)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func (m *Manager) reload(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, m.binary, "-s", "reload", "-c", m.mainConfig)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func (m *Manager) generatedPath() string {
	return filepath.Join(m.includeDir, generatedFileName)
}

var configTemplate = `# Generated by npm-go. Manual changes will be overwritten.
# Managed proxy hosts are rendered from the sqlite database.

map $http_upgrade $npm_go_connection_upgrade {
    default upgrade;
    ''      close;
}
{{ range . }}
server {
    listen 80;
    listen [::]:80;
    server_name {{ join .DomainNames " " }};

    location / {
        proxy_pass {{ .ForwardScheme }}://{{ address .ForwardHost .ForwardPort }};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
{{- if .WebSocketEnabled }}
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $npm_go_connection_upgrade;
{{- end }}
        proxy_connect_timeout 60s;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }
}
{{ end }}
`
