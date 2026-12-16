package nginx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/proxyhost"
)

const generatedFileName = "quietgateway.conf"

// Manager renders, validates and reloads the local Nginx configuration.
type Manager struct {
	mu          sync.Mutex
	binary      string
	mainConfig  string
	includeDir  string
	enabled     bool
	lastError   string
	lastApplied *time.Time
	included    bool
	caBundle    string
	verifyTLS   bool
}

// Options configures optional Nginx integration behavior.
type Options struct {
	CABundle          string
	VerifyUpstreamTLS bool
}

// New creates an Nginx configuration manager.
func New(binary, mainConfig, includeDir string, enabled bool, optionValues ...Options) *Manager {
	mainConfig, _ = filepath.Abs(mainConfig)
	includeDir, _ = filepath.Abs(includeDir)
	options := Options{
		CABundle:          defaultCABundle(),
		VerifyUpstreamTLS: true,
	}
	if len(optionValues) > 0 {
		options = optionValues[0]
	}
	return &Manager{
		binary:     binary,
		mainConfig: mainConfig,
		includeDir: includeDir,
		enabled:    enabled,
		caBundle:   options.CABundle,
		verifyTLS:  options.VerifyUpstreamTLS,
	}
}

func defaultCABundle() string {
	switch runtime.GOOS {
	case "darwin":
		return "/etc/ssl/cert.pem"
	case "windows":
		return ""
	default:
		return "/etc/ssl/certs/ca-certificates.crt"
	}
}

// Enabled reports whether Nginx management is active.
func (m *Manager) Enabled() bool {
	return m.enabled
}

// Status describes the local Nginx integration.
type Status struct {
	Managed           bool       `json:"managed"`
	BinaryAvailable   bool       `json:"binaryAvailable"`
	MainConfig        string     `json:"mainConfig"`
	GeneratedConfig   string     `json:"generatedConfig"`
	GeneratedExists   bool       `json:"generatedExists"`
	Writable          bool       `json:"writable"`
	IncludeVerified   bool       `json:"includeVerified"`
	Ready             bool       `json:"ready"`
	VerifyUpstreamTLS bool       `json:"verifyUpstreamTLS"`
	LastError         string     `json:"lastError,omitempty"`
	LastAppliedAt     *time.Time `json:"lastAppliedAt,omitempty"`
}

// Status returns the current Nginx integration status.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()

	_, lookupErr := exec.LookPath(m.binary)
	generated := m.generatedPath()
	_, statErr := os.Stat(generated)
	writable := directoryWritable(m.includeDir)
	ready := m.enabled &&
		lookupErr == nil &&
		statErr == nil &&
		writable &&
		m.included &&
		m.lastError == "" &&
		m.lastApplied != nil

	var lastApplied *time.Time
	if m.lastApplied != nil {
		value := *m.lastApplied
		lastApplied = &value
	}
	return Status{
		Managed:           m.enabled,
		BinaryAvailable:   lookupErr == nil,
		MainConfig:        m.mainConfig,
		GeneratedConfig:   generated,
		GeneratedExists:   statErr == nil,
		Writable:          writable,
		IncludeVerified:   m.included,
		Ready:             ready,
		VerifyUpstreamTLS: m.verifyTLS,
		LastError:         m.lastError,
		LastAppliedAt:     lastApplied,
	}
}

// Apply renders all enabled proxy hosts, validates the resulting Nginx
// configuration and reloads Nginx when the configuration is valid.
func (m *Manager) Apply(ctx context.Context, hosts []model.ProxyHost) error {
	if !m.enabled {
		return nil
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.lastError = ""
	if err := cleanupStaleTemporaryFiles(m.includeDir); err != nil {
		m.lastError = err.Error()
		return err
	}

	content, err := render(hosts, Options{CABundle: m.caBundle, VerifyUpstreamTLS: m.verifyTLS})
	if err != nil {
		m.lastError = err.Error()
		return fmt.Errorf("render nginx configuration: %w", err)
	}
	publishedIncluded := m.included && m.generatedExists()
	previous, err := m.writeGenerated(content)
	if err != nil {
		m.lastError = err.Error()
		return err
	}

	testCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	output, included, err := m.test(testCtx, m.mainConfig, m.generatedPath())
	if err != nil {
		restoreErr := m.restoreGenerated(previous)
		if restoreErr != nil {
			m.included = false
			failure := fmt.Errorf("nginx configuration test failed: %w: %s; restore previous configuration: %v", err, strings.TrimSpace(output), restoreErr)
			m.lastError = failure.Error()
			return failure
		}
		m.included = publishedIncluded
		failure := fmt.Errorf("nginx configuration test failed: %w: %s", err, strings.TrimSpace(output))
		m.lastError = failure.Error()
		return failure
	}

	reloadCtx, cancelReload := context.WithTimeout(ctx, 15*time.Second)
	defer cancelReload()
	if output, err := m.reload(reloadCtx); err != nil {
		restoreErr := m.restoreGenerated(previous)
		if restoreErr != nil {
			m.included = false
			failure := fmt.Errorf("nginx reload failed: %w: %s; restore previous configuration: %v", err, output, restoreErr)
			m.lastError = failure.Error()
			return failure
		}
		m.included = publishedIncluded
		failure := fmt.Errorf("nginx reload failed: %w: %s", err, output)
		m.lastError = failure.Error()
		return failure
	}

	m.included = included
	now := time.Now().UTC()
	m.lastApplied = &now
	m.lastError = ""
	return nil
}

func (m *Manager) generatedExists() bool {
	_, err := os.Stat(m.generatedPath())
	return err == nil
}

// Validate renders and tests a candidate configuration in an isolated staging
// directory without modifying the live generated file or reloading Nginx.
func (m *Manager) Validate(ctx context.Context, hosts []model.ProxyHost) error {
	if !m.enabled {
		return nil
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if err := cleanupStaleTemporaryFiles(m.includeDir); err != nil {
		return err
	}
	content, err := render(hosts, Options{CABundle: m.caBundle, VerifyUpstreamTLS: m.verifyTLS})
	if err != nil {
		return fmt.Errorf("render nginx configuration: %w", err)
	}
	staged, err := m.stageCandidate(content)
	if err != nil {
		return fmt.Errorf("stage nginx candidate configuration: %w", err)
	}
	defer os.RemoveAll(staged.root)

	testCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	output, _, testErr := m.test(testCtx, staged.mainConfig, staged.generatedPath)
	if testErr != nil {
		return fmt.Errorf("nginx configuration test failed: %w: %s", testErr, strings.TrimSpace(output))
	}
	return nil
}

type stagedConfiguration struct {
	root          string
	mainConfig    string
	generatedPath string
}

func (m *Manager) stageCandidate(content []byte) (stagedConfiguration, error) {
	root, err := os.MkdirTemp("", "quietgateway-nginx-stage-*")
	if err != nil {
		return stagedConfiguration{}, fmt.Errorf("create staging directory: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(root)
		}
	}()

	includeDir := filepath.Join(root, "conf.d")
	if err := os.Mkdir(includeDir, 0o700); err != nil {
		return stagedConfiguration{}, fmt.Errorf("create staging include directory: %w", err)
	}
	if err := m.populateStagedIncludeDir(includeDir); err != nil {
		return stagedConfiguration{}, err
	}
	generatedPath := filepath.Join(includeDir, generatedFileName)
	if err := os.WriteFile(generatedPath, content, 0o600); err != nil {
		return stagedConfiguration{}, fmt.Errorf("write staged nginx configuration: %w", err)
	}

	mainContent, err := os.ReadFile(m.mainConfig)
	if err != nil {
		return stagedConfiguration{}, fmt.Errorf("read main nginx configuration: %w", err)
	}
	rewritten, replacements, err := rewriteIncludeDirectives(mainContent, m.mainConfig, m.includeDir, includeDir)
	if err != nil {
		return stagedConfiguration{}, err
	}
	if replacements == 0 {
		return stagedConfiguration{}, fmt.Errorf("main nginx configuration %s does not actively include managed directory %s", m.mainConfig, m.includeDir)
	}
	stagedMainConfig := filepath.Join(root, "nginx.conf")
	if err := os.WriteFile(stagedMainConfig, rewritten, 0o600); err != nil {
		return stagedConfiguration{}, fmt.Errorf("write staged main nginx configuration: %w", err)
	}

	cleanup = false
	return stagedConfiguration{
		root:          root,
		mainConfig:    stagedMainConfig,
		generatedPath: generatedPath,
	}, nil
}

func (m *Manager) populateStagedIncludeDir(stagingDir string) error {
	entries, err := os.ReadDir(m.includeDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("inspect nginx include directory for staging: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == generatedFileName || isStaleTemporaryFile(name) {
			continue
		}
		source := filepath.Join(m.includeDir, name)
		destination := filepath.Join(stagingDir, name)
		if err := stageIncludeEntry(source, destination); err != nil {
			return fmt.Errorf("stage nginx include %s: %w", name, err)
		}
	}
	return nil
}

func stageIncludeEntry(source, destination string) error {
	if err := os.Symlink(source, destination); err == nil {
		return nil
	}
	return copyStagedIncludeEntry(source, destination)
}

func copyStagedIncludeEntry(source, destination string) error {
	info, err := os.Stat(source)
	if err != nil {
		return err
	}
	if info.IsDir() {
		if err := os.Mkdir(destination, 0o700); err != nil {
			return err
		}
		entries, err := os.ReadDir(source)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if err := copyStagedIncludeEntry(
				filepath.Join(source, entry.Name()),
				filepath.Join(destination, entry.Name()),
			); err != nil {
				return err
			}
		}
		return nil
	}
	content, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	return os.WriteFile(destination, content, 0o600)
}

// Render creates a deterministic Nginx configuration for the supplied hosts.
func Render(hosts []model.ProxyHost) ([]byte, error) {
	return render(hosts, Options{CABundle: defaultCABundle(), VerifyUpstreamTLS: true})
}

func render(hosts []model.ProxyHost, options Options) ([]byte, error) {
	tmpl, err := template.New("nginx").Funcs(template.FuncMap{
		"join": strings.Join,
		"address": func(host string, port int) string {
			return net.JoinHostPort(host, fmt.Sprintf("%d", port))
		},
		"quote":     nginxQuote,
		"caBundle":  func() string { return options.CABundle },
		"verifyTLS": func() bool { return options.VerifyUpstreamTLS },
	}).Parse(configTemplate)
	if err != nil {
		return nil, fmt.Errorf("parse nginx template: %w", err)
	}

	enabledHosts := make([]model.ProxyHost, 0, len(hosts))
	hasTLS := false
	for _, host := range hosts {
		if !host.Enabled {
			continue
		}
		if err := proxyhost.Validate(&host); err != nil {
			return nil, fmt.Errorf("validate proxy host %q before rendering: %w", host.Name, err)
		}
		if host.ForwardScheme == "https" && options.VerifyUpstreamTLS && strings.TrimSpace(options.CABundle) == "" {
			return nil, fmt.Errorf("proxy host %q uses HTTPS but no nginx CA bundle is configured for certificate verification", host.Name)
		}
		if host.CertificateID != nil {
			if strings.TrimSpace(host.SSLCertificatePath) == "" || strings.TrimSpace(host.SSLPrivateKeyPath) == "" {
				return nil, fmt.Errorf("proxy host %q has a certificate assigned without certificate and key paths", host.Name)
			}
			hasTLS = true
		} else if host.ForceSSL {
			return nil, fmt.Errorf("proxy host %q enables Force SSL without a certificate", host.Name)
		}
		if host.AccessListID != nil {
			if host.AccessList == nil {
				return nil, fmt.Errorf("proxy host %q references access list %d which was not loaded", host.Name, *host.AccessListID)
			}
			if len(host.AccessList.Users) > 0 && strings.TrimSpace(host.AccessList.AuthFilePath) == "" {
				return nil, fmt.Errorf("proxy host %q references access list %d without an auth file path", host.Name, *host.AccessListID)
			}
		}
		enabledHosts = append(enabledHosts, host)
	}

	data := struct {
		Hosts  []model.ProxyHost
		HasTLS bool
	}{
		Hosts:  enabledHosts,
		HasTLS: hasTLS,
	}
	var output bytes.Buffer
	if err := tmpl.Execute(&output, data); err != nil {
		return nil, fmt.Errorf("execute nginx template: %w", err)
	}
	return output.Bytes(), nil
}

func nginxQuote(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	return `"` + value + `"`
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
	temporary, err := os.CreateTemp(directory, ".quietgateway-*.tmp")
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

func (m *Manager) test(ctx context.Context, mainConfig, generatedPath string) (string, bool, error) {
	stdout := newConfigurationMarkerDetector(generatedPath)
	stderr := &diagnosticBuffer{limit: maxDiagnosticBytes}
	cmd := exec.CommandContext(ctx, m.binary, "-T", "-c", mainConfig)
	configureCommand(cmd)
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		stdout.finish()
		return stderr.String(), false, err
	}
	stdout.finish()
	if stderr.blockingWarning != "" {
		return stderr.String(), false, fmt.Errorf("nginx reported a blocking configuration warning: %s", stderr.blockingWarning)
	}
	if !stdout.found {
		return stderr.String(), false, errors.New("generated nginx configuration is not included by the main nginx configuration")
	}
	return stderr.String(), true, nil
}

const maxDiagnosticBytes = 16 * 1024

type diagnosticBuffer struct {
	limit           int
	content         []byte
	truncated       bool
	tail            []byte
	blockingWarning string
}

func (buffer *diagnosticBuffer) Write(data []byte) (int, error) {
	buffer.detectBlockingWarning(data)
	remaining := buffer.limit - len(buffer.content)
	if remaining > 0 {
		if len(data) > remaining {
			buffer.content = append(buffer.content, data[:remaining]...)
			buffer.truncated = true
		} else {
			buffer.content = append(buffer.content, data...)
		}
	} else if len(data) > 0 {
		buffer.truncated = true
	}
	return len(data), nil
}

func (buffer *diagnosticBuffer) String() string {
	output := strings.TrimSpace(string(buffer.content))
	if buffer.truncated {
		output += "\n[diagnostic output truncated]"
	}
	return output
}

func (buffer *diagnosticBuffer) detectBlockingWarning(data []byte) {
	if buffer.blockingWarning != "" {
		return
	}
	phrases := blockingNginxWarningPhrases()
	maximumPhraseLength := 0
	for _, phrase := range phrases {
		if len(phrase) > maximumPhraseLength {
			maximumPhraseLength = len(phrase)
		}
	}
	lowerData := strings.ToLower(string(data))
	for _, phrase := range phrases {
		if strings.Contains(lowerData, phrase) {
			buffer.blockingWarning = phrase
			return
		}
	}
	if len(buffer.tail) > 0 {
		boundaryLength := maximumPhraseLength - 1
		if boundaryLength > len(data) {
			boundaryLength = len(data)
		}
		boundary := strings.ToLower(string(buffer.tail) + string(data[:boundaryLength]))
		for _, phrase := range phrases {
			if strings.Contains(boundary, phrase) {
				buffer.blockingWarning = phrase
				return
			}
		}
	}
	tailLength := maximumPhraseLength - 1
	if tailLength > len(data) {
		tailLength = len(data)
	}
	buffer.tail = append(buffer.tail[:0], data[len(data)-tailLength:]...)
}

func (m *Manager) reload(ctx context.Context) (string, error) {
	stderr := &diagnosticBuffer{limit: maxDiagnosticBytes}
	cmd := exec.CommandContext(ctx, m.binary, "-s", "reload", "-c", m.mainConfig)
	configureCommand(cmd)
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdout = io.Discard
	cmd.Stderr = stderr
	err := cmd.Run()
	return stderr.String(), err
}

// rewriteIncludeDirectives redirects include directives that target the live
// managed directory to an isolated staging directory. A temporary copy of the
// main configuration is used so candidate validation never publishes the
// candidate to the live include path.
func rewriteIncludeDirectives(content []byte, mainConfigPath, includeDir, stagingDir string) ([]byte, int, error) {
	prefixes := includePathPrefixes(mainConfigPath, includeDir)
	stagingPath := filepath.ToSlash(stagingDir)
	var output bytes.Buffer
	output.Grow(len(content))

	atDirectiveStart := true
	expectIncludeArgument := false
	replacements := 0
	index := 0
	for index < len(content) {
		character := content[index]
		if character == '#' {
			end := bytes.IndexByte(content[index:], '\n')
			if end < 0 {
				output.Write(content[index:])
				break
			}
			output.Write(content[index : index+end+1])
			index += end + 1
			continue
		}
		if isNginxSpace(character) {
			output.WriteByte(character)
			index++
			continue
		}
		if character == ';' || character == '{' || character == '}' {
			output.WriteByte(character)
			index++
			atDirectiveStart = true
			expectIncludeArgument = false
			continue
		}

		start := index
		var value string
		var quote byte
		closed := true
		if character == '"' || character == '\'' {
			quote = character
			index++
			quoteClosed := false
			var decoded strings.Builder
			for index < len(content) {
				current := content[index]
				if current == '\\' && index+1 < len(content) {
					decoded.WriteByte(content[index+1])
					index += 2
					continue
				}
				if current == quote {
					index++
					quoteClosed = true
					break
				}
				decoded.WriteByte(current)
				index++
			}
			closed = quoteClosed
			value = decoded.String()
		} else {
			for index < len(content) {
				current := content[index]
				if isNginxSpace(current) || current == ';' || current == '{' || current == '}' || current == '#' {
					break
				}
				index++
			}
			value = string(content[start:index])
		}

		raw := string(content[start:index])
		if !closed {
			output.WriteString(raw)
			break
		}
		if expectIncludeArgument {
			if rewritten, changed := replaceIncludePath(value, prefixes, stagingPath); changed {
				raw = formatIncludePathToken(rewritten, quote)
				replacements++
			}
			output.WriteString(raw)
			expectIncludeArgument = false
			atDirectiveStart = false
			continue
		}
		if atDirectiveStart && quote == 0 && value == "include" {
			expectIncludeArgument = true
			output.WriteString(raw)
			atDirectiveStart = false
			continue
		}
		output.WriteString(raw)
		atDirectiveStart = false
	}
	if expectIncludeArgument {
		return nil, 0, errors.New("main nginx configuration has an incomplete include directive")
	}
	return output.Bytes(), replacements, nil
}

func includePathPrefixes(mainConfigPath, includeDir string) []string {
	candidates := []string{includeDir, canonicalConfigPath(includeDir)}
	if relative, err := filepath.Rel(filepath.Dir(mainConfigPath), includeDir); err == nil &&
		relative != "." && relative != "" && relative != ".." &&
		!strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		candidates = append(candidates, relative, "."+string(filepath.Separator)+relative)
	}
	seen := make(map[string]struct{}, len(candidates)*2)
	prefixes := make([]string, 0, len(candidates)*2)
	for _, candidate := range candidates {
		for _, value := range []string{candidate, filepath.ToSlash(candidate)} {
			if value == "" {
				continue
			}
			if _, exists := seen[value]; exists {
				continue
			}
			seen[value] = struct{}{}
			prefixes = append(prefixes, value)
		}
	}
	return prefixes
}

func replaceIncludePath(value string, prefixes []string, stagingPath string) (string, bool) {
	for _, prefix := range prefixes {
		if !pathHasPrefix(value, prefix) {
			continue
		}
		replacement := stagingPath
		if runtime.GOOS == "windows" && strings.Contains(value, `\`) && !strings.Contains(value, "/") {
			replacement = filepath.FromSlash(stagingPath)
		}
		return replacement + value[len(prefix):], true
	}
	return value, false
}

func pathHasPrefix(value, prefix string) bool {
	if len(value) < len(prefix) {
		return false
	}
	if runtime.GOOS == "windows" {
		if !strings.EqualFold(value[:len(prefix)], prefix) {
			return false
		}
	} else if value[:len(prefix)] != prefix {
		return false
	}
	if len(value) == len(prefix) {
		return true
	}
	next := value[len(prefix)]
	return next == '/' || next == '\\'
}

func formatIncludePathToken(value string, quote byte) string {
	if quote == 0 && !strings.ContainsAny(value, " \t\r\n;{}#\"'\\") {
		return value
	}
	if quote == '\'' {
		return "'" + strings.ReplaceAll(value, "'", `\'`) + "'"
	}
	escaped := strings.ReplaceAll(value, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

func isNginxSpace(value byte) bool {
	return value == ' ' || value == '\t' || value == '\r' || value == '\n'
}

func (m *Manager) generatedPath() string {
	return filepath.Join(m.includeDir, generatedFileName)
}

func (m *Manager) configurationIncluded(output string) bool {
	expected := canonicalConfigPath(m.generatedPath())
	for _, line := range strings.Split(output, "\n") {
		if configurationMarkerMatches(line, expected) {
			return true
		}
	}
	return false
}

type configurationMarkerDetector struct {
	expected string
	pending  []byte
	found    bool
}

func newConfigurationMarkerDetector(generatedPath string) *configurationMarkerDetector {
	return &configurationMarkerDetector{expected: canonicalConfigPath(generatedPath)}
}

func (detector *configurationMarkerDetector) Write(data []byte) (int, error) {
	combined := append(detector.pending, data...)
	start := 0
	for index, character := range combined {
		if character != '\n' {
			continue
		}
		if configurationMarkerMatches(string(combined[start:index]), detector.expected) {
			detector.found = true
		}
		start = index + 1
	}
	detector.pending = append(detector.pending[:0], combined[start:]...)
	if len(detector.pending) > maxDiagnosticBytes {
		// A configuration-file marker cannot legitimately be this long. Drop
		// the oversized partial line instead of allowing unbounded growth.
		detector.pending = nil
	}
	return len(data), nil
}

func (detector *configurationMarkerDetector) finish() {
	if len(detector.pending) > 0 {
		detector.found = configurationMarkerMatches(string(detector.pending), detector.expected) || detector.found
		detector.pending = nil
	}
}

func configurationMarkerMatches(line, expected string) bool {
	line = strings.TrimSpace(line)
	const markerPrefix = "# configuration file "
	if !strings.HasPrefix(line, markerPrefix) || !strings.HasSuffix(line, ":") {
		return false
	}
	path := strings.TrimSuffix(strings.TrimPrefix(line, markerPrefix), ":")
	return configPathsEqual(canonicalConfigPath(path), expected)
}

func canonicalConfigPath(path string) string {
	path = filepath.Clean(strings.TrimSpace(path))
	if absolute, err := filepath.Abs(path); err == nil {
		path = absolute
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	return filepath.Clean(path)
}

func configPathsEqual(left, right string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(left, right)
	}
	return left == right
}

func blockingNginxWarning(output string) string {
	lowerOutput := strings.ToLower(output)
	for _, phrase := range blockingNginxWarningPhrases() {
		if strings.Contains(lowerOutput, phrase) {
			return phrase
		}
	}
	return ""
}

func blockingNginxWarningPhrases() []string {
	return []string{
		"conflicting server name",
		"conflicting listen options",
	}
}

func directoryWritable(directory string) bool {
	if info, err := os.Stat(directory); err != nil || !info.IsDir() {
		return false
	}
	temporary, err := os.CreateTemp(directory, ".quietgateway-status-*")
	if err != nil {
		return false
	}
	name := temporary.Name()
	temporary.Close()
	os.Remove(name)
	return true
}

func isStaleTemporaryFile(name string) bool {
	return strings.HasPrefix(name, ".quietgateway-") && strings.HasSuffix(name, ".tmp")
}

func cleanupStaleTemporaryFiles(directory string) error {
	entries, err := os.ReadDir(directory)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("inspect nginx include directory: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !isStaleTemporaryFile(name) {
			continue
		}
		if err := os.Remove(filepath.Join(directory, name)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove stale nginx temporary file %s: %w", name, err)
		}
	}
	return nil
}

var configTemplate = `# Generated by quietgateway. Manual changes will be overwritten.
# Managed proxy hosts are rendered from the sqlite database.

map $http_upgrade $npm_go_connection_upgrade {
    default upgrade;
    ''      close;
}

{{ if .HasTLS }}
ssl_session_cache shared:NPMGoSSL:10m;
ssl_session_timeout 1d;
{{ end }}

{{ define "proxy_location" }}
    location / {
        proxy_pass {{ .ForwardScheme }}://{{ address .ForwardHost .ForwardPort }};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
{{- if eq .ForwardScheme "https" }}
        proxy_ssl_server_name on;
        proxy_ssl_name {{ quote .ForwardHost }};
{{- if verifyTLS }}
        proxy_ssl_verify on;
{{- if caBundle }}
        proxy_ssl_trusted_certificate {{ quote (caBundle) }};
{{- end }}
{{- else }}
        proxy_ssl_verify off;
{{- end }}
{{- end }}
{{- range .CustomHeaders }}
        proxy_set_header {{ .Name }} {{ quote .Value }};
{{- end }}
{{- if .WebSocketEnabled }}
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $npm_go_connection_upgrade;
{{- end }}
{{- with .AccessList }}
{{- if .Users }}
        auth_basic "Authorization required";
        auth_basic_user_file {{ quote .AuthFilePath }};
{{- if not .PassAuth }}
        proxy_set_header Authorization "";
{{- end }}
{{- end }}
{{- if .Clients }}
{{- range .Clients }}
        {{ .Directive }} {{ .Address }};
{{- end }}
        deny all;
{{- end }}
        satisfy {{ if .SatisfyAny }}any{{ else }}all{{ end }};
{{- end }}
        proxy_connect_timeout 60s;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
{{- if .AdvancedConfig }}
{{ .AdvancedConfig }}
{{- end }}
    }
{{ end }}
{{- range .Hosts }}
{{- if .SSLCertificatePath }}
server {
    listen 80;
    listen [::]:80;
    server_name {{ join .DomainNames " " }};
{{- if .ForceSSL }}
    return 301 https://$host$request_uri;
{{- else }}
{{ template "proxy_location" . }}
{{- end }}
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name {{ join .DomainNames " " }};
    ssl_certificate {{ quote .SSLCertificatePath }};
    ssl_certificate_key {{ quote .SSLPrivateKeyPath }};
    ssl_protocols TLSv1.2 TLSv1.3;
{{ template "proxy_location" . }}
}
{{- else }}
server {
    listen 80;
    listen [::]:80;
    server_name {{ join .DomainNames " " }};
{{ template "proxy_location" . }}
}
{{- end }}
{{ end }}
`
