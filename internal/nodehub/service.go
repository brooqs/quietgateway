// Package nodehub coordinates remote QuietGateway edge nodes from the hub.
// The hub stores the desired state (proxy hosts, certificates, access
// lists) and pushes it to node agents over their token-protected HTTP API.
package nodehub

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/brooqs/quietgateway/internal/accesslist"
	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/node"
	"github.com/brooqs/quietgateway/internal/store"
)

// ValidationError marks caller-correctable input problems.
type ValidationError struct{ Message string }

func (e *ValidationError) Error() string { return e.Message }

// IsValidationError reports whether err is a validation error.
func IsValidationError(err error) bool {
	var target *ValidationError
	return errors.As(err, &target)
}

func validationErrorf(format string, args ...any) *ValidationError {
	return &ValidationError{Message: fmt.Sprintf(format, args...)}
}

// Service manages edge node records, tokens and configuration pushes.
type Service struct {
	store   store.Store
	dataDir string
	logger  *slog.Logger
	client  *http.Client

	mu sync.Mutex
}

// NewService creates the edge node coordinator.
func NewService(database store.Store, dataDir string, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		store:   database,
		dataDir: dataDir,
		logger:  logger,
		client:  &http.Client{Timeout: 45 * time.Second},
	}
}

func (s *Service) tokenPath(id int64) string {
	return filepath.Join(s.dataDir, "secrets", "edge-node-"+strconv.FormatInt(id, 10)+".token")
}

func (s *Service) writeToken(id int64, token string) error {
	dir := filepath.Join(s.dataDir, "secrets")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create secrets directory: %w", err)
	}
	temp, err := os.CreateTemp(dir, ".edge-node-token-*.tmp")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer os.Remove(name)
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.WriteString(token + "\n"); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(name, s.tokenPath(id))
}

func (s *Service) readToken(id int64) (string, error) {
	data, err := os.ReadFile(s.tokenPath(id))
	if err != nil {
		return "", fmt.Errorf("read edge node token: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", errors.New("edge node token file is empty")
	}
	return token, nil
}

func (s *Service) removeToken(id int64) {
	if err := os.Remove(s.tokenPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.logger.Warn("remove edge node token", "id", id, "error", err)
	}
}

func validateNodeURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", validationErrorf("node URL is required")
	}
	if strings.ContainsAny(raw, " \t\r\n") {
		return "", validationErrorf("node URL must not contain whitespace")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", validationErrorf("node URL is invalid: %v", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", validationErrorf("node URL must start with http:// or https://")
	}
	if parsed.Host == "" {
		return "", validationErrorf("node URL must include a host")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", validationErrorf("node URL must not include credentials, query or fragment")
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	return strings.TrimRight(parsed.String(), "/"), nil
}

func validateNodeName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", validationErrorf("node name is required")
	}
	if len(name) > 100 {
		return "", validationErrorf("node name must be at most 100 characters")
	}
	if strings.ContainsAny(name, "\r\n\t") {
		return "", validationErrorf("node name contains invalid characters")
	}
	return name, nil
}

// Create registers a new edge node and returns its bearer token once.
func (s *Service) Create(ctx context.Context, name, rawURL string) (model.EdgeNode, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name, err := validateNodeName(name)
	if err != nil {
		return model.EdgeNode{}, "", err
	}
	nodeURL, err := validateNodeURL(rawURL)
	if err != nil {
		return model.EdgeNode{}, "", err
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return model.EdgeNode{}, "", fmt.Errorf("generate node token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	created, err := s.store.CreateEdgeNode(ctx, model.EdgeNode{Name: name, URL: nodeURL})
	if err != nil {
		return model.EdgeNode{}, "", err
	}
	if err := s.writeToken(created.ID, token); err != nil {
		_ = s.store.DeleteEdgeNode(ctx, created.ID)
		return model.EdgeNode{}, "", err
	}
	if _, _, err := s.ensureSSHKey(created.ID); err != nil {
		s.removeToken(created.ID)
		_ = s.store.DeleteEdgeNode(ctx, created.ID)
		return model.EdgeNode{}, "", err
	}
	return created, token, nil
}

// List returns all edge nodes.
func (s *Service) List(ctx context.Context) ([]model.EdgeNode, error) {
	nodes, err := s.store.ListEdgeNodes(ctx)
	if err != nil {
		return nil, err
	}
	if nodes == nil {
		nodes = []model.EdgeNode{}
	}
	return nodes, nil
}

// Delete removes an edge node. Callers must ensure no proxy host references it.
func (s *Service) Delete(ctx context.Context, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.store.DeleteEdgeNode(ctx, id); err != nil {
		return err
	}
	s.removeToken(id)
	s.removeSSHKey(id)
	return nil
}

type nodeStatusResponse struct {
	Version   string          `json:"version"`
	Hosts     int             `json:"hosts"`
	LastError string          `json:"lastError"`
	Nginx     json.RawMessage `json:"nginx"`
}

type applyResponse struct {
	Applied bool   `json:"applied"`
	Hosts   int    `json:"hosts"`
	Version string `json:"version"`
}

func (s *Service) callNode(ctx context.Context, method, path string, token string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("contact edge node: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		message := strings.TrimSpace(string(raw))
		if len(message) > 300 {
			message = message[:300] + "…"
		}
		if message == "" {
			return fmt.Errorf("edge node returned HTTP %d", resp.StatusCode)
		}
		return fmt.Errorf("edge node returned HTTP %d: %s", resp.StatusCode, message)
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode edge node response: %w", err)
		}
	}
	return nil
}

// Test checks connectivity with the node's status endpoint and records the
// result on the node record.
func (s *Service) Test(ctx context.Context, id int64) (model.EdgeNode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	edgeNode, err := s.store.EdgeNodeByID(ctx, id)
	if err != nil {
		return model.EdgeNode{}, err
	}
	token, err := s.readToken(id)
	if err != nil {
		s.recordFailure(ctx, edgeNode, err)
		return model.EdgeNode{}, err
	}
	var status nodeStatusResponse
	if err := s.callNode(ctx, http.MethodGet, edgeNode.URL+"/api/node/status", token, nil, &status); err != nil {
		s.recordFailure(ctx, edgeNode, err)
		return model.EdgeNode{}, err
	}
	now := time.Now().UTC()
	edgeNode.LastSeenAt = &now
	edgeNode.Version = status.Version
	edgeNode.LastError = ""
	if err := s.store.UpdateEdgeNode(ctx, edgeNode); err != nil {
		return model.EdgeNode{}, fmt.Errorf("persist edge node status: %w", err)
	}
	return edgeNode, nil
}

// Sync builds the desired state for an edge node and pushes it.
func (s *Service) Sync(ctx context.Context, id int64) (model.EdgeNode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	edgeNode, err := s.store.EdgeNodeByID(ctx, id)
	if err != nil {
		return model.EdgeNode{}, err
	}
	token, err := s.readToken(id)
	if err != nil {
		s.recordFailure(ctx, edgeNode, err)
		return model.EdgeNode{}, err
	}
	desired, err := s.buildDesiredState(ctx, id)
	if err != nil {
		s.recordFailure(ctx, edgeNode, err)
		return model.EdgeNode{}, err
	}
	payload, err := json.Marshal(desired)
	if err != nil {
		return model.EdgeNode{}, fmt.Errorf("encode desired state: %w", err)
	}
	var response applyResponse
	if err := s.callNode(ctx, http.MethodPut, edgeNode.URL+"/api/node/apply", token, payload, &response); err != nil {
		s.recordFailure(ctx, edgeNode, err)
		return model.EdgeNode{}, err
	}
	now := time.Now().UTC()
	edgeNode.LastSeenAt = &now
	edgeNode.LastError = ""
	if response.Version != "" {
		edgeNode.Version = response.Version
	}
	if err := s.store.UpdateEdgeNode(ctx, edgeNode); err != nil {
		return model.EdgeNode{}, fmt.Errorf("persist edge node status: %w", err)
	}
	return edgeNode, nil
}

func (s *Service) recordFailure(ctx context.Context, edgeNode model.EdgeNode, cause error) {
	edgeNode.LastError = cause.Error()
	if len(edgeNode.LastError) > 500 {
		edgeNode.LastError = edgeNode.LastError[:500]
	}
	if err := s.store.UpdateEdgeNode(ctx, edgeNode); err != nil {
		s.logger.Warn("record edge node failure", "id", edgeNode.ID, "error", err)
	}
}

func (s *Service) buildDesiredState(ctx context.Context, nodeID int64) (node.DesiredState, error) {
	hosts, err := s.store.ListProxyHosts(ctx)
	if err != nil {
		return node.DesiredState{}, fmt.Errorf("list proxy hosts: %w", err)
	}
	desired := node.DesiredState{Hosts: []model.ProxyHost{}, Certificates: []node.Certificate{}, AccessLists: []node.AccessList{}}
	seenCerts := map[int64]bool{}
	seenLists := map[int64]bool{}
	for _, host := range hosts {
		if host.NodeID != nodeID {
			continue
		}
		if host.CertificateID != nil && !seenCerts[*host.CertificateID] {
			cert, err := s.store.CertificateByID(ctx, *host.CertificateID)
			if err != nil {
				return node.DesiredState{}, fmt.Errorf("load certificate %d: %w", *host.CertificateID, err)
			}
			chain, err := os.ReadFile(cert.CertificatePath)
			if err != nil {
				return node.DesiredState{}, fmt.Errorf("read certificate %d: %w", cert.ID, err)
			}
			key, err := os.ReadFile(cert.PrivateKeyPath)
			if err != nil {
				return node.DesiredState{}, fmt.Errorf("read certificate key %d: %w", cert.ID, err)
			}
			desired.Certificates = append(desired.Certificates, node.Certificate{
				ID:            cert.ID,
				FullChainPEM:  string(chain),
				PrivateKeyPEM: string(key),
			})
			seenCerts[cert.ID] = true
		}
		if host.AccessListID != nil && !seenLists[*host.AccessListID] {
			list, err := s.store.AccessListByID(ctx, *host.AccessListID)
			if err != nil {
				return node.DesiredState{}, fmt.Errorf("load access list %d: %w", *host.AccessListID, err)
			}
			htpasswd := ""
			if len(list.Users) > 0 {
				authPath, err := accesslist.AuthFilePath(s.dataDir, list.ID)
				if err != nil {
					return node.DesiredState{}, err
				}
				content, err := os.ReadFile(authPath)
				if err != nil {
					return node.DesiredState{}, fmt.Errorf("read access list %d htpasswd: %w", list.ID, err)
				}
				htpasswd = string(content)
			}
			users := make([]model.AccessListUser, 0, len(list.Users))
			for _, user := range list.Users {
				users = append(users, model.AccessListUser{Username: user.Username})
			}
			desired.AccessLists = append(desired.AccessLists, node.AccessList{
				ID:         list.ID,
				Name:       list.Name,
				SatisfyAny: list.SatisfyAny,
				PassAuth:   list.PassAuth,
				Clients:    list.Clients,
				Users:      users,
				Htpasswd:   htpasswd,
			})
			seenLists[list.ID] = true
		}
		// Strip hub-local asset paths; the node materializes its own.
		host.SSLCertificatePath = ""
		host.SSLPrivateKeyPath = ""
		host.AccessList = nil
		desired.Hosts = append(desired.Hosts, host)
	}
	return desired, nil
}
