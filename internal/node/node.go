// Package node implements the edge-node agent used by QuietGateway hub
// instances to manage Nginx on a remote VPS. The agent exposes a small
// token-protected HTTP API (intended to listen only on a tailnet/private
// interface), materializes certificates and access-list files under its
// data directory, and applies the desired proxy-host configuration through
// the existing Nginx manager (render -> nginx -t -> atomic reload).
package node

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/nginx"
)

const (
	// maxApplyBody caps the desired-state JSON body. Certificates and
	// access-list files travel inside it.
	maxApplyBody = 8 << 20
	// maxPEMBytes bounds an individual certificate or key payload.
	maxPEMBytes = 256 << 10
)

// Nginx is the subset of *nginx.Manager the agent needs. It is an
// interface so the agent can be tested without touching a real Nginx.
type Nginx interface {
	Apply(ctx context.Context, hosts []model.ProxyHost) error
	Status() nginx.Status
}

// Certificate carries a hub-issued certificate to the node.
type Certificate struct {
	ID            int64  `json:"id"`
	FullChainPEM  string `json:"fullchainPem"`
	PrivateKeyPEM string `json:"privateKeyPem"`
}

// AccessList carries an access list and its rendered htpasswd content.
type AccessList struct {
	ID         int64                    `json:"id"`
	Name       string                   `json:"name"`
	SatisfyAny bool                     `json:"satisfyAny"`
	PassAuth   bool                     `json:"passAuth"`
	Clients    []model.AccessListClient `json:"clients"`
	Users      []model.AccessListUser   `json:"users"`
	Htpasswd   string                   `json:"htpasswd"`
}

// DesiredState is the payload the hub sends to the node.
type DesiredState struct {
	Hosts        []model.ProxyHost `json:"hosts"`
	Certificates []Certificate     `json:"certificates"`
	AccessLists  []AccessList      `json:"accessLists"`
}

// Agent serves the node API.
type Agent struct {
	version   string
	dataDir   string
	token     string
	nginx     Nginx
	logger    *slog.Logger
	startedAt time.Time

	mu            sync.Mutex
	lastAppliedAt *time.Time
	lastHostCount int
	lastError     string
}

// NewAgent creates an edge node agent. token must be non-empty.
func NewAgent(version, dataDir, token string, applier Nginx, logger *slog.Logger) *Agent {
	if logger == nil {
		logger = slog.Default()
	}
	return &Agent{
		version:   version,
		dataDir:   dataDir,
		token:     token,
		nginx:     applier,
		logger:    logger,
		startedAt: time.Now().UTC(),
	}
}

type apiError struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	var payload apiError
	payload.Error.Code = code
	payload.Error.Message = message
	writeJSON(w, status, payload)
}

// Handler returns the authenticated node HTTP API.
func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", a.handleStatus)
	mux.HandleFunc("GET /api/node/status", a.handleStatus)
	mux.HandleFunc("PUT /api/node/apply", a.handleApply)
	mux.HandleFunc("POST /api/node/apply", a.handleApply)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "node endpoint not found")
	})
	return a.authenticate(mux)
}

func (a *Agent) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := strings.TrimSpace(r.Header.Get("Authorization"))
		provided := ""
		if len(header) > len("Bearer ") && strings.EqualFold(header[:len("Bearer ")], "Bearer ") {
			provided = strings.TrimSpace(header[len("Bearer "):])
		}
		if a.token == "" || len(provided) != len(a.token) ||
			subtle.ConstantTimeCompare([]byte(provided), []byte(a.token)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid node token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *Agent) handleStatus(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	lastApplied := a.lastAppliedAt
	hosts := a.lastHostCount
	lastError := a.lastError
	a.mu.Unlock()
	var nginxStatus nginx.Status
	if a.nginx != nil {
		nginxStatus = a.nginx.Status()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":       a.version,
		"startedAt":     a.startedAt,
		"lastAppliedAt": lastApplied,
		"hosts":         hosts,
		"lastError":     lastError,
		"nginx":         nginxStatus,
	})
}

func (a *Agent) handleApply(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxApplyBody)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var state DesiredState
	if err := decoder.Decode(&state); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid desired state payload: "+err.Error())
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	hosts, err := a.materialize(state)
	if err != nil {
		a.lastError = err.Error()
		writeError(w, http.StatusUnprocessableEntity, "apply_failed", err.Error())
		return
	}
	if a.nginx == nil {
		err = errors.New("nginx manager is not configured")
	} else {
		err = a.nginx.Apply(r.Context(), hosts)
	}
	if err != nil {
		a.lastError = err.Error()
		a.logger.Warn("node apply failed", "error", err)
		writeError(w, http.StatusUnprocessableEntity, "apply_failed", err.Error())
		return
	}
	now := time.Now().UTC()
	a.lastAppliedAt = &now
	a.lastHostCount = len(hosts)
	a.lastError = ""
	a.cleanupStale(state)
	a.logger.Info("node configuration applied", "hosts", len(hosts))
	var nginxStatus nginx.Status
	if a.nginx != nil {
		nginxStatus = a.nginx.Status()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"applied":       true,
		"version":       a.version,
		"hosts":         len(hosts),
		"lastAppliedAt": now,
		"nginx":         nginxStatus,
	})
}

func (a *Agent) certificateDir(id int64) string {
	return filepath.Join(a.dataDir, "certificates", strconv.FormatInt(id, 10))
}

func (a *Agent) accessListDir(id int64) string {
	return filepath.Join(a.dataDir, "access-lists", strconv.FormatInt(id, 10))
}

// materialize validates the desired state, writes certificates and
// access-list files under the node data directory and returns hosts with
// local paths populated for the Nginx renderer.
func (a *Agent) materialize(state DesiredState) ([]model.ProxyHost, error) {
	if err := os.MkdirAll(a.dataDir, 0o750); err != nil {
		return nil, fmt.Errorf("create node data directory: %w", err)
	}
	certs := map[int64]struct{ chain, key string }{}
	for _, cert := range state.Certificates {
		if cert.ID <= 0 {
			return nil, fmt.Errorf("certificate id must be positive")
		}
		if _, exists := certs[cert.ID]; exists {
			return nil, fmt.Errorf("duplicate certificate id %d", cert.ID)
		}
		if len(cert.FullChainPEM) == 0 || len(cert.FullChainPEM) > maxPEMBytes ||
			len(cert.PrivateKeyPEM) == 0 || len(cert.PrivateKeyPEM) > maxPEMBytes {
			return nil, fmt.Errorf("certificate %d has an invalid size", cert.ID)
		}
		if err := validateCertificatePEM(cert.FullChainPEM, cert.PrivateKeyPEM); err != nil {
			return nil, fmt.Errorf("certificate %d: %w", cert.ID, err)
		}
		dir := a.certificateDir(cert.ID)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create certificate directory %d: %w", cert.ID, err)
		}
		chainPath := filepath.Join(dir, "fullchain.pem")
		keyPath := filepath.Join(dir, "privkey.pem")
		if err := writeFileAtomic(chainPath, []byte(cert.FullChainPEM), 0o600); err != nil {
			return nil, fmt.Errorf("write certificate %d: %w", cert.ID, err)
		}
		if err := writeFileAtomic(keyPath, []byte(cert.PrivateKeyPEM), 0o600); err != nil {
			return nil, fmt.Errorf("write certificate key %d: %w", cert.ID, err)
		}
		certs[cert.ID] = struct{ chain, key string }{chain: chainPath, key: keyPath}
	}

	lists := map[int64]model.AccessList{}
	for _, list := range state.AccessLists {
		if list.ID <= 0 {
			return nil, fmt.Errorf("access list id must be positive")
		}
		if _, exists := lists[list.ID]; exists {
			return nil, fmt.Errorf("duplicate access list id %d", list.ID)
		}
		if len(list.Users) > 0 && strings.TrimSpace(list.Htpasswd) == "" {
			return nil, fmt.Errorf("access list %d has users but no htpasswd content", list.ID)
		}
		dir := a.accessListDir(list.ID)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create access list directory %d: %w", list.ID, err)
		}
		authPath := filepath.Join(dir, "htpasswd")
		if len(list.Users) > 0 {
			if err := writeFileAtomic(authPath, []byte(list.Htpasswd), 0o600); err != nil {
				return nil, fmt.Errorf("write access list %d: %w", list.ID, err)
			}
		}
		lists[list.ID] = model.AccessList{
			ID:           list.ID,
			Name:         list.Name,
			SatisfyAny:   list.SatisfyAny,
			PassAuth:     list.PassAuth,
			Clients:      list.Clients,
			Users:        list.Users,
			AuthFilePath: authPath,
		}
	}

	hosts := make([]model.ProxyHost, 0, len(state.Hosts))
	for _, host := range state.Hosts {
		if host.CertificateID != nil {
			paths, ok := certs[*host.CertificateID]
			if !ok {
				return nil, fmt.Errorf("proxy host %q references unknown certificate %d", host.Name, *host.CertificateID)
			}
			host.SSLCertificatePath = paths.chain
			host.SSLPrivateKeyPath = paths.key
		} else {
			host.SSLCertificatePath = ""
			host.SSLPrivateKeyPath = ""
		}
		if host.AccessListID != nil {
			list, ok := lists[*host.AccessListID]
			if !ok {
				return nil, fmt.Errorf("proxy host %q references unknown access list %d", host.Name, *host.AccessListID)
			}
			listCopy := list
			host.AccessList = &listCopy
		} else {
			host.AccessList = nil
		}
		hosts = append(hosts, host)
	}
	return hosts, nil
}

func validateCertificatePEM(chainPEM, keyPEM string) error {
	if _, err := tls.X509KeyPair([]byte(chainPEM), []byte(keyPEM)); err != nil {
		return fmt.Errorf("certificate and key do not form a valid pair: %w", err)
	}
	block, _ := pem.Decode([]byte(chainPEM))
	if block == nil {
		return errors.New("certificate chain is not valid PEM")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return fmt.Errorf("parse leaf certificate: %w", err)
	}
	return nil
}

func writeFileAtomic(path string, content []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(dir, ".quietgateway-node-*.tmp")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer os.Remove(name)
	if err := temp.Chmod(mode); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(content); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// cleanupStale removes certificate/access-list directories that are no
// longer referenced by the applied state. Only numeric directories under
// the agent's own subdirectories are touched.
func (a *Agent) cleanupStale(state DesiredState) {
	keepCerts := map[string]bool{}
	for _, cert := range state.Certificates {
		keepCerts[strconv.FormatInt(cert.ID, 10)] = true
	}
	keepLists := map[string]bool{}
	for _, list := range state.AccessLists {
		keepLists[strconv.FormatInt(list.ID, 10)] = true
	}
	cleanupDir := func(root string, keep map[string]bool) {
		entries, err := os.ReadDir(root)
		if err != nil {
			return
		}
		for _, entry := range entries {
			if !entry.IsDir() || keep[entry.Name()] {
				continue
			}
			if _, err := strconv.ParseInt(entry.Name(), 10, 64); err != nil {
				continue
			}
			_ = os.RemoveAll(filepath.Join(root, entry.Name()))
		}
	}
	cleanupDir(filepath.Join(a.dataDir, "certificates"), keepCerts)
	cleanupDir(filepath.Join(a.dataDir, "access-lists"), keepLists)
}
