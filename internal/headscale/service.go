package headscale

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/brooqs/quietgateway/internal/store"
)

const (
	settingAPIURL      = "headscale_api_url"
	settingLoginServer = "headscale_login_server"
	secretFileName     = "headscale-api-key"
)

// Service coordinates persisted Headscale connection settings and API calls.
type Service struct {
	store   store.Store
	dataDir string
	logger  *slog.Logger
	mu      sync.Mutex
}

// NewService creates the Headscale management service.
func NewService(database store.Store, dataDir string, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{store: database, dataDir: dataDir, logger: logger}
}

func (s *Service) secretPath() string {
	return filepath.Join(s.dataDir, "secrets", secretFileName)
}

func (s *Service) readAPIKey() (string, error) {
	data, err := os.ReadFile(s.secretPath())
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read headscale api key: %w", err)
	}
	return strings.TrimSpace(string(data)), nil
}

func (s *Service) writeAPIKey(key string) error {
	if err := os.MkdirAll(filepath.Dir(s.secretPath()), 0o700); err != nil {
		return fmt.Errorf("create secrets directory: %w", err)
	}
	temp, err := os.CreateTemp(filepath.Dir(s.secretPath()), ".headscale-key-*.tmp")
	if err != nil {
		return fmt.Errorf("create headscale api key temp file: %w", err)
	}
	name := temp.Name()
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		os.Remove(name)
		return err
	}
	if _, err := temp.WriteString(key + "\n"); err != nil {
		temp.Close()
		os.Remove(name)
		return err
	}
	if err := temp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, s.secretPath()); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

func (s *Service) removeAPIKey() error {
	err := os.Remove(s.secretPath())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s *Service) load(ctx context.Context) (Config, string, error) {
	apiURL, err := s.store.GetSetting(ctx, settingAPIURL)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return Config{}, "", fmt.Errorf("load headscale api url: %w", err)
	}
	loginServer, err := s.store.GetSetting(ctx, settingLoginServer)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return Config{}, "", fmt.Errorf("load headscale login server: %w", err)
	}
	key, err := s.readAPIKey()
	if err != nil {
		return Config{}, "", err
	}
	return Config{
		APIURL:           strings.TrimSpace(apiURL),
		LoginServer:      strings.TrimSpace(loginServer),
		APIKeyConfigured: key != "",
	}, key, nil
}

func (c Config) configured(key string) bool {
	return c.APIURL != "" && c.LoginServer != "" && key != ""
}

func validateBaseURL(field, value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", validationErrorf("%s is required", field)
	}
	if strings.ContainsAny(value, " \t\r\n") {
		return "", validationErrorf("%s must not contain whitespace", field)
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return "", validationErrorf("%s is invalid: %v", field, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", validationErrorf("%s must start with http:// or https://", field)
	}
	if parsed.Host == "" {
		return "", validationErrorf("%s must include a host", field)
	}
	if parsed.User != nil {
		return "", validationErrorf("%s must not include credentials", field)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", validationErrorf("%s must not include a query or fragment", field)
	}
	if parsed.Path != "" && parsed.Path != "/" {
		trimmed := strings.TrimRight(parsed.Path, "/")
		if strings.HasSuffix(trimmed, "/api/v1") {
			parsed.Path = strings.TrimSuffix(trimmed, "/api/v1")
		} else if strings.HasSuffix(trimmed, "/api") {
			parsed.Path = strings.TrimSuffix(trimmed, "/api")
		} else {
			return "", validationErrorf("%s must not contain a path", field)
		}
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

func (s *Service) clientFor(config Config, key string) *Client {
	return NewClient(config.APIURL, key)
}

func (s *Service) requireClient(ctx context.Context) (*Client, Config, error) {
	config, key, err := s.load(ctx)
	if err != nil {
		return nil, Config{}, err
	}
	if !config.configured(key) {
		return nil, config, ErrNotConfigured
	}
	return s.clientFor(config, key), config, nil
}

// Config returns the public connection configuration.
func (s *Service) Config(ctx context.Context) (Config, error) {
	config, _, err := s.load(ctx)
	return config, err
}

// Status returns the saved configuration and a live connection check.
func (s *Service) Status(ctx context.Context) (Status, error) {
	config, key, err := s.load(ctx)
	if err != nil {
		return Status{}, err
	}
	status := Status{Config: config, Configured: config.configured(key)}
	if !status.Configured {
		return status, nil
	}
	version, checkErr := s.clientFor(config, key).Version(ctx)
	if checkErr != nil {
		status.Error = checkErr.Error()
		return status, nil
	}
	status.Connected = true
	status.Version = &version
	return status, nil
}

// UpdateConfig validates and tests the connection before persisting it.
func (s *Service) UpdateConfig(ctx context.Context, apiURL, loginServer, apiKey string, clearAPIKey bool) (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, currentKey, err := s.load(ctx)
	if err != nil {
		return Status{}, err
	}
	normalizedAPIURL, err := validateBaseURL("API URL", apiURL)
	if err != nil {
		return Status{}, err
	}
	normalizedLoginServer, err := validateBaseURL("Login server", loginServer)
	if err != nil {
		return Status{}, err
	}
	key := strings.TrimSpace(apiKey)
	if clearAPIKey {
		key = ""
	} else if key == "" {
		key = currentKey
	}
	if key == "" {
		return Status{}, validationErrorf("API key is required")
	}
	if strings.ContainsAny(key, " \t\r\n") || len(key) < 8 || len(key) > 512 {
		return Status{}, validationErrorf("API key is invalid")
	}
	candidate := Config{
		APIURL:           normalizedAPIURL,
		LoginServer:      normalizedLoginServer,
		APIKeyConfigured: true,
	}
	if _, err := s.clientFor(candidate, key).Check(ctx); err != nil {
		return Status{}, fmt.Errorf("connection test failed: %w", err)
	}
	if clearAPIKey {
		if err := s.removeAPIKey(); err != nil {
			return Status{}, err
		}
	} else if strings.TrimSpace(apiKey) != "" {
		if err := s.writeAPIKey(key); err != nil {
			return Status{}, err
		}
	}
	if err := s.store.SetSetting(ctx, settingAPIURL, normalizedAPIURL); err != nil {
		return Status{}, fmt.Errorf("save headscale api url: %w", err)
	}
	if err := s.store.SetSetting(ctx, settingLoginServer, normalizedLoginServer); err != nil {
		return Status{}, fmt.Errorf("save headscale login server: %w", err)
	}
	_ = current
	return s.Status(ctx)
}

// Overview returns the dashboard summary.
func (s *Service) Overview(ctx context.Context) (Overview, error) {
	client, _, err := s.requireClient(ctx)
	if err != nil {
		return Overview{}, err
	}
	version, err := client.Version(ctx)
	if err != nil {
		return Overview{}, err
	}
	users, err := client.ListUsers(ctx)
	if err != nil {
		return Overview{}, err
	}
	nodes, err := client.ListNodes(ctx)
	if err != nil {
		return Overview{}, err
	}
	overview := Overview{
		Version:   version,
		UserCount: len(users),
		NodeCount: len(nodes),
	}
	var latest time.Time
	for _, node := range nodes {
		if node.Online {
			overview.OnlineNodes++
		} else {
			overview.OfflineNodes++
		}
		if node.LastSeen == "" {
			continue
		}
		parsed, parseErr := time.Parse(time.RFC3339Nano, node.LastSeen)
		if parseErr != nil {
			continue
		}
		if parsed.After(latest) {
			latest = parsed
			overview.LastSeen = node.LastSeen
			overview.LastSeenNode = node.Name
			if node.GivenName != "" {
				overview.LastSeenNode = node.GivenName
			}
		}
	}
	return overview, nil
}

// Nodes lists all nodes with key material redacted.
func (s *Service) Nodes(ctx context.Context) ([]NodeView, error) {
	client, _, err := s.requireClient(ctx)
	if err != nil {
		return nil, err
	}
	nodes, err := client.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	views := make([]NodeView, 0, len(nodes))
	for _, node := range nodes {
		views = append(views, sanitizeNode(node))
	}
	return views, nil
}

// Node returns one node with key material redacted.
func (s *Service) Node(ctx context.Context, id string) (NodeView, error) {
	if strings.TrimSpace(id) == "" {
		return NodeView{}, validationErrorf("node id is required")
	}
	client, _, err := s.requireClient(ctx)
	if err != nil {
		return NodeView{}, err
	}
	node, err := client.GetNode(ctx, id)
	if err != nil {
		return NodeView{}, err
	}
	return sanitizeNode(node), nil
}

// RenameNode renames a node.
func (s *Service) RenameNode(ctx context.Context, id, name string) (NodeView, error) {
	name = strings.TrimSpace(name)
	if strings.TrimSpace(id) == "" {
		return NodeView{}, validationErrorf("node id is required")
	}
	if err := validateName("node name", name); err != nil {
		return NodeView{}, err
	}
	client, _, err := s.requireClient(ctx)
	if err != nil {
		return NodeView{}, err
	}
	if err := client.RenameNode(ctx, id, name); err != nil {
		return NodeView{}, err
	}
	node, err := client.GetNode(ctx, id)
	if err != nil {
		return NodeView{}, err
	}
	return sanitizeNode(node), nil
}

// DeleteNode removes a node.
func (s *Service) DeleteNode(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" {
		return validationErrorf("node id is required")
	}
	client, _, err := s.requireClient(ctx)
	if err != nil {
		return err
	}
	return client.DeleteNode(ctx, id)
}

// normalizeRoutes validates and normalizes an optional list of IPv4 CIDRs.
func normalizeRoutes(routes []string, required bool) ([]string, error) {
	cleaned := make([]string, 0, len(routes))
	seen := map[string]bool{}
	for _, route := range routes {
		route = strings.TrimSpace(route)
		if route == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(route)
		if err != nil {
			return nil, validationErrorf("route %q is not a valid CIDR", route)
		}
		if !prefix.Addr().Is4() {
			return nil, validationErrorf("route %q must be an IPv4 CIDR", route)
		}
		normalized := prefix.Masked().String()
		if strings.HasSuffix(normalized, "/0") {
			return nil, validationErrorf("route %q is not allowed", route)
		}
		if seen[normalized] {
			continue
		}
		seen[normalized] = true
		cleaned = append(cleaned, normalized)
	}
	if required && len(cleaned) == 0 {
		return nil, validationErrorf("at least one subnet route is required")
	}
	return cleaned, nil
}

// ApproveRoutes replaces the approved subnet routes for a node.
func (s *Service) ApproveRoutes(ctx context.Context, id string, routes []string) (NodeView, error) {
	if strings.TrimSpace(id) == "" {
		return NodeView{}, validationErrorf("node id is required")
	}
	cleaned, err := normalizeRoutes(routes, false)
	if err != nil {
		return NodeView{}, err
	}
	client, _, err := s.requireClient(ctx)
	if err != nil {
		return NodeView{}, err
	}
	node, err := client.ApproveRoutes(ctx, id, cleaned)
	if err != nil {
		return NodeView{}, err
	}
	return sanitizeNode(node), nil
}

// Users lists Headscale accounts.
func (s *Service) Users(ctx context.Context) ([]User, error) {
	client, _, err := s.requireClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.ListUsers(ctx)
}

// CreateUser creates an account.
func (s *Service) CreateUser(ctx context.Context, name string) (User, error) {
	name = strings.TrimSpace(name)
	if err := validateName("user name", name); err != nil {
		return User{}, err
	}
	client, _, err := s.requireClient(ctx)
	if err != nil {
		return User{}, err
	}
	return client.CreateUser(ctx, name)
}

// RenameUser renames an account.
func (s *Service) RenameUser(ctx context.Context, oldName, newName string) error {
	oldName = strings.TrimSpace(oldName)
	newName = strings.TrimSpace(newName)
	if err := validateName("user name", oldName); err != nil {
		return err
	}
	if err := validateName("new user name", newName); err != nil {
		return err
	}
	client, _, err := s.requireClient(ctx)
	if err != nil {
		return err
	}
	return client.RenameUser(ctx, oldName, newName)
}

// DeleteUser removes an account.
func (s *Service) DeleteUser(ctx context.Context, name string) error {
	name = strings.TrimSpace(name)
	if err := validateName("user name", name); err != nil {
		return err
	}
	client, _, err := s.requireClient(ctx)
	if err != nil {
		return err
	}
	return client.DeleteUser(ctx, name)
}

// RegisterNode mints a preauth key and renders the tailscale up command.
// Optional subnet routes are appended as --advertise-routes so a lab host
// can join directly as a subnet router.
func (s *Service) RegisterNode(ctx context.Context, user string, reusable, ephemeral bool, lifetime time.Duration, routes []string) (RegisterResult, error) {
	user = strings.TrimSpace(user)
	if err := validateName("user name", user); err != nil {
		return RegisterResult{}, err
	}
	if lifetime <= 0 || lifetime > 365*24*time.Hour {
		return RegisterResult{}, validationErrorf("expiration must be between 1 hour and 365 days")
	}
	cleanedRoutes, err := normalizeRoutes(routes, false)
	if err != nil {
		return RegisterResult{}, err
	}
	client, config, err := s.requireClient(ctx)
	if err != nil {
		return RegisterResult{}, err
	}
	key, err := client.CreatePreAuthKey(ctx, user, reusable, ephemeral, lifetime)
	if err != nil {
		return RegisterResult{}, err
	}
	command := fmt.Sprintf("tailscale up --login-server %s --authkey %s", config.LoginServer, key.Key)
	if len(cleanedRoutes) > 0 {
		command += " --advertise-routes=" + strings.Join(cleanedRoutes, ",")
	}
	return RegisterResult{Key: key.Key, Command: command, User: user, Routes: cleanedRoutes}, nil
}

// PreAuthKeys lists a user's preauth keys without exposing key values.
func (s *Service) PreAuthKeys(ctx context.Context, user string) ([]PreAuthKeyView, error) {
	user = strings.TrimSpace(user)
	if err := validateName("user name", user); err != nil {
		return nil, err
	}
	client, _, err := s.requireClient(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := client.ListPreAuthKeys(ctx, user)
	if err != nil {
		return nil, err
	}
	views := make([]PreAuthKeyView, 0, len(keys))
	for _, key := range keys {
		views = append(views, PreAuthKeyView{
			ID:         key.ID,
			Reusable:   key.Reusable,
			Ephemeral:  key.Ephemeral,
			Used:       key.Used,
			Expiration: formatTime(key.Expiration),
			CreatedAt:  formatTime(key.CreatedAt),
			ACLTags:    nonNilStrings(key.ACLTags),
		})
	}
	return views, nil
}

// ExpirePreAuthKey revokes a preauth key.
func (s *Service) ExpirePreAuthKey(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" {
		return validationErrorf("preauth key id is required")
	}
	client, _, err := s.requireClient(ctx)
	if err != nil {
		return err
	}
	return client.ExpirePreAuthKey(ctx, id)
}

func validateName(label, value string) error {
	if value == "" {
		return validationErrorf("%s is required", label)
	}
	if len(value) > 63 {
		return validationErrorf("%s must be at most 63 characters", label)
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return validationErrorf("%s may contain only letters, digits, dot, dash and underscore", label)
	}
	return nil
}
