package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/brooqs/quietgateway/internal/accesslist"
	"github.com/brooqs/quietgateway/internal/certificate"
	"github.com/brooqs/quietgateway/internal/firewall"
	"github.com/brooqs/quietgateway/internal/headscale"
	"github.com/brooqs/quietgateway/internal/mesh"
	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/nginx"
	"github.com/brooqs/quietgateway/internal/nodehub"
	"github.com/brooqs/quietgateway/internal/npmimport"
	"github.com/brooqs/quietgateway/internal/password"
	"github.com/brooqs/quietgateway/internal/proxyhost"
	"github.com/brooqs/quietgateway/internal/settings"
	"github.com/brooqs/quietgateway/internal/store"
	"github.com/brooqs/quietgateway/internal/ui"
	"github.com/brooqs/quietgateway/internal/wan"
	"github.com/brooqs/quietgateway/internal/wireguard"
)

const (
	sessionCookieName = "npm_go_session"
	maxRequestBody    = 1 << 20
)

// Options configures the HTTP server.
type Options struct {
	Store             store.Store
	Nginx             *nginx.Manager
	Logger            *slog.Logger
	SessionTTL        time.Duration
	SecureCookie      bool
	TrustedProxies    []string
	DataDir           string
	CertificateIssuer certificate.Issuer
	Settings          settings.Loaded
	SettingsDefaults  settings.Defaults
	Version           string
	WireGuard         *wireguard.Service
	Firewall          *firewall.Manager
	WAN               *wan.Service
	Headscale         *headscale.Service
	Mesh              *mesh.Service
	NodeHub           *nodehub.Service
	ListenAddr        string
}

// Server exposes the embedded API and web UI.
type Server struct {
	store               store.Store
	nginx               *nginx.Manager
	logger              *slog.Logger
	sessionTTL          time.Duration
	secureCookie        bool
	dummyHash           string
	mutationMu          sync.Mutex
	loginIPLimiter      *loginLimiter
	loginAccountLimiter *loginLimiter
	trustedProxies      []netip.Prefix
	dataDir             string
	certificateIssuer   certificate.Issuer
	certificateMu       sync.Mutex
	settingsMu          sync.RWMutex
	settings            settings.Loaded
	settingsDefaults    settings.Defaults
	version             string
	wireGuard           *wireguard.Service
	firewall            *firewall.Manager
	wan                 *wan.Service
	headscale           *headscale.Service
	mesh                *mesh.Service
	nodeHub             *nodehub.Service
	listenAddr          string
	dashboard           dashboardState
}

// New creates an HTTP server.
func New(options Options) *Server {
	logger := options.Logger
	if logger == nil {
		logger = slog.Default()
	}
	sessionTTL := options.SessionTTL
	if sessionTTL <= 0 {
		sessionTTL = 24 * time.Hour
	}
	dummyHash, err := password.Hash("quietgateway-invalid-password-placeholder")
	if err != nil {
		logger.Error("generate dummy password hash", "error", err)
	}
	trustedProxies, proxyErr := parseTrustedProxies(options.TrustedProxies)
	if proxyErr != nil {
		logger.Error("parse trusted proxies", "error", proxyErr)
	}
	settingsDefaults := options.SettingsDefaults
	if len(settingsDefaults.ACMEDNSResolvers) == 0 {
		settingsDefaults.ACMEDNSResolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	version := options.Version
	if version == "" {
		version = "dev"
	}
	return &Server{
		store:               options.Store,
		nginx:               options.Nginx,
		logger:              logger,
		sessionTTL:          sessionTTL,
		secureCookie:        options.SecureCookie,
		dummyHash:           dummyHash,
		loginIPLimiter:      newLoginLimiter(10, 5*time.Minute, 5*time.Minute),
		loginAccountLimiter: newLoginLimiter(10, 15*time.Minute, 5*time.Minute),
		trustedProxies:      trustedProxies,
		dataDir:             options.DataDir,
		certificateIssuer:   options.CertificateIssuer,
		settings:            options.Settings,
		settingsDefaults:    settingsDefaults,
		version:             version,
		wireGuard:           options.WireGuard,
		firewall:            options.Firewall,
		wan:                 options.WAN,
		headscale:           options.Headscale,
		mesh:                options.Mesh,
		nodeHub:             options.NodeHub,
		listenAddr:          options.ListenAddr,
	}
}

// Handler returns the complete HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/dashboard", s.requireAuth(s.requirePasswordChanged(s.handleDashboard)))
	mux.HandleFunc("POST /api/dashboard/refresh", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleDashboardRefresh))))
	mux.HandleFunc("GET /api/dashboard/history", s.requireAuth(s.requirePasswordChanged(s.handleDashboardHistory)))
	mux.HandleFunc("POST /api/auth/login", s.withStateChange(s.handleLogin))
	mux.HandleFunc("POST /api/auth/logout", s.withStateChange(s.handleLogout))
	mux.HandleFunc("GET /api/auth/me", s.requireAuth(s.handleCurrentUser))
	mux.HandleFunc("POST /api/auth/password", s.requireAuth(s.withStateChange(s.handleChangePassword)))

	mux.HandleFunc("GET /api/setup/state", s.requireAuth(s.requirePasswordChanged(s.handleGetSetupState)))
	mux.HandleFunc("GET /api/setup/preflight", s.requireAuth(s.requirePasswordChanged(s.handleSetupPreflight)))
	mux.HandleFunc("POST /api/setup/plan", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleSetupPlan))))
	mux.HandleFunc("POST /api/setup/apply", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleSetupApply))))
	mux.HandleFunc("POST /api/setup/complete", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleSetupComplete))))
	mux.HandleFunc("POST /api/setup/reset", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleSetupReset))))

	mux.HandleFunc("GET /api/proxy-hosts", s.requireAuth(s.requirePasswordChanged(s.handleListProxyHosts)))
	mux.HandleFunc("POST /api/proxy-hosts", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleCreateProxyHost))))
	mux.HandleFunc("GET /api/proxy-hosts/{id}", s.requireAuth(s.requirePasswordChanged(s.handleGetProxyHost)))
	mux.HandleFunc("PUT /api/proxy-hosts/{id}", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleUpdateProxyHost))))
	mux.HandleFunc("DELETE /api/proxy-hosts/{id}", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleDeleteProxyHost))))

	mux.HandleFunc("GET /api/certificates", s.requireAuth(s.requirePasswordChanged(s.handleListCertificates)))
	mux.HandleFunc("POST /api/certificates", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleCreateCertificate))))
	mux.HandleFunc("POST /api/certificates/custom", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleCreateCustomCertificate))))
	mux.HandleFunc("GET /api/certificates/{id}", s.requireAuth(s.requirePasswordChanged(s.handleGetCertificate)))
	mux.HandleFunc("DELETE /api/certificates/{id}", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleDeleteCertificate))))
	mux.HandleFunc("POST /api/certificates/{id}/renew", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleRenewCertificate))))
	mux.HandleFunc("GET /api/settings", s.requireAuth(s.requirePasswordChanged(s.handleGetSettings)))
	mux.HandleFunc("PUT /api/settings", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleUpdateSettings))))

	mux.HandleFunc("GET /api/access-lists", s.requireAuth(s.requirePasswordChanged(s.handleListAccessLists)))
	mux.HandleFunc("POST /api/access-lists", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleCreateAccessList))))
	mux.HandleFunc("GET /api/access-lists/{id}", s.requireAuth(s.requirePasswordChanged(s.handleGetAccessList)))
	mux.HandleFunc("PUT /api/access-lists/{id}", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleUpdateAccessList))))
	mux.HandleFunc("DELETE /api/access-lists/{id}", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleDeleteAccessList))))
	mux.HandleFunc("POST /api/import-npm/preview", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handlePreviewNPMImport))))
	mux.HandleFunc("POST /api/import-npm/commit", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleCommitNPMImport))))

	mux.HandleFunc("GET /api/nginx/status", s.requireAuth(s.requirePasswordChanged(s.handleNginxStatus)))
	mux.HandleFunc("POST /api/nginx/reload", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleNginxReload))))

	mux.HandleFunc("GET /api/wireguard/config", s.requireAuth(s.requirePasswordChanged(s.handleWireGuardGetConfig)))
	mux.HandleFunc("PUT /api/wireguard/config", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleWireGuardPutConfig))))
	mux.HandleFunc("GET /api/wireguard/peers", s.requireAuth(s.requirePasswordChanged(s.handleWireGuardListPeers)))
	mux.HandleFunc("POST /api/wireguard/peers", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleWireGuardCreatePeer))))
	mux.HandleFunc("PUT /api/wireguard/peers/{id}", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleWireGuardUpdatePeer))))
	mux.HandleFunc("DELETE /api/wireguard/peers/{id}", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleWireGuardDeletePeer))))
	mux.HandleFunc("POST /api/wireguard/peers/{id}/rotate", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleWireGuardRotatePeer))))
	mux.HandleFunc("GET /api/wireguard/status", s.requireAuth(s.requirePasswordChanged(s.handleWireGuardStatus)))

	mux.HandleFunc("GET /api/firewall/status", s.requireAuth(s.requirePasswordChanged(s.handleFirewallGetStatus)))
	mux.HandleFunc("POST /api/firewall/mode", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleFirewallSetMode))))
	mux.HandleFunc("POST /api/firewall/secure/confirm", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleFirewallConfirmSecure))))
	mux.HandleFunc("POST /api/firewall/close-ssh", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleFirewallCloseSSH))))
	mux.HandleFunc("POST /api/firewall/allowances", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleFirewallSetAllowances))))

	mux.HandleFunc("GET /api/wan/config", s.requireAuth(s.requirePasswordChanged(s.handleWANGetConfig)))
	mux.HandleFunc("PUT /api/wan/config", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleWANPutConfig))))
	mux.HandleFunc("POST /api/wan/up", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleWANUp))))
	mux.HandleFunc("POST /api/wan/down", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleWANDown))))
	mux.HandleFunc("GET /api/wan/status", s.requireAuth(s.requirePasswordChanged(s.handleWANStatus)))

	mux.HandleFunc("GET /api/headscale/policy", s.requireAuth(s.requirePasswordChanged(s.handleHeadscaleGetPolicy)))
	mux.HandleFunc("POST /api/headscale/policy/groups", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleHeadscalePolicyGroup))))
	mux.HandleFunc("POST /api/headscale/policy/tags", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleHeadscalePolicyTag))))
	mux.HandleFunc("POST /api/headscale/policy/rules", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleHeadscalePolicyRule))))
	mux.HandleFunc("POST /api/headscale/policy/subnet-rule", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleHeadscaleSubnetRule))))
	mux.HandleFunc("GET /api/headscale/local", s.requireAuth(s.requirePasswordChanged(s.handleHeadscaleLocalStatus)))
	mux.HandleFunc("POST /api/headscale/local/advertise", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleHeadscaleAdvertiseRoutes))))
	mux.HandleFunc("GET /api/edge-nodes", s.requireAuth(s.requirePasswordChanged(s.handleListEdgeNodes)))
	mux.HandleFunc("POST /api/edge-nodes", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleCreateEdgeNode))))
	mux.HandleFunc("DELETE /api/edge-nodes/{id}", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleDeleteEdgeNode))))
	mux.HandleFunc("POST /api/edge-nodes/{id}/test", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleTestEdgeNode))))
	mux.HandleFunc("POST /api/edge-nodes/{id}/sync", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleSyncEdgeNode))))
	mux.HandleFunc("POST /api/edge-nodes/preflight", s.requireAuth(s.requirePasswordChanged(s.handlePreflightEdgeNode)))
	mux.HandleFunc("POST /api/edge-nodes/provision", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleProvisionEdgeNode))))
	mux.HandleFunc("GET /api/edge-ssh-key", s.requireAuth(s.requirePasswordChanged(s.handleManagementSSHKey)))
	mux.HandleFunc("POST /api/edge-ssh-key/rotate", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleRotateManagementSSHKey))))
	mux.HandleFunc("GET /api/edge-nodes/{id}/ssh-key", s.requireAuth(s.requirePasswordChanged(s.handleEdgeNodeSSHKey)))
	mux.HandleFunc("POST /api/edge-nodes/{id}/deploy", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleDeployEdgeNode))))

	mux.HandleFunc("GET /api/headscale/status", s.requireAuth(s.requirePasswordChanged(s.handleHeadscaleStatus)))
	mux.HandleFunc("PUT /api/headscale/config", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleHeadscaleUpdateConfig))))
	mux.HandleFunc("GET /api/headscale/overview", s.requireAuth(s.requirePasswordChanged(s.handleHeadscaleOverview)))
	mux.HandleFunc("GET /api/headscale/nodes", s.requireAuth(s.requirePasswordChanged(s.handleHeadscaleListNodes)))
	mux.HandleFunc("GET /api/headscale/nodes/{id}", s.requireAuth(s.requirePasswordChanged(s.handleHeadscaleGetNode)))
	mux.HandleFunc("POST /api/headscale/nodes/{id}/rename", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleHeadscaleRenameNode))))
	mux.HandleFunc("DELETE /api/headscale/nodes/{id}", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleHeadscaleDeleteNode))))
	mux.HandleFunc("POST /api/headscale/nodes/{id}/routes", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleHeadscaleApproveRoutes))))
	mux.HandleFunc("GET /api/headscale/users", s.requireAuth(s.requirePasswordChanged(s.handleHeadscaleListUsers)))
	mux.HandleFunc("POST /api/headscale/users", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleHeadscaleCreateUser))))
	mux.HandleFunc("POST /api/headscale/users/{name}/rename", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleHeadscaleRenameUser))))
	mux.HandleFunc("DELETE /api/headscale/users/{name}", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleHeadscaleDeleteUser))))
	mux.HandleFunc("POST /api/headscale/register", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleHeadscaleRegisterNode))))
	mux.HandleFunc("GET /api/headscale/preauthkeys", s.requireAuth(s.requirePasswordChanged(s.handleHeadscaleListPreAuthKeys)))
	mux.HandleFunc("DELETE /api/headscale/preauthkeys/{id}", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleHeadscaleExpirePreAuthKey))))

	embeddedUI := ui.Handler(s.version)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
			writeAPIError(w, http.StatusNotFound, "not_found", "API endpoint not found.")
			return
		}
		embeddedUI.ServeHTTP(w, r)
	})

	return s.recoverPanic(s.securityHeaders(s.logRequests(mux)))
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"service": "quietgateway",
		"version": s.version,
		"time":    time.Now().UTC(),
	})
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var request loginRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}

	email, validEmail := normalizeLoginEmail(request.Email)
	request.Email = email
	if !validEmail || request.Password == "" {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "A valid email and password are required.")
		return
	}

	ipKey := clientAddress(r.RemoteAddr, r.Header.Get("X-Forwarded-For"), s.trustedProxies)
	accountKey := "account:" + request.Email
	now := time.Now()
	if retryAfter, allowed := s.loginIPLimiter.reserve(ipKey, now); !allowed {
		writeRateLimitResponse(w, retryAfter)
		return
	}

	user, err := s.store.UserByEmail(r.Context(), request.Email)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.loginIPLimiter.cancel(ipKey, time.Now())
		s.internalError(w, "load login user", err)
		return
	}

	// Only known accounts consume account-limiter state. This keeps arbitrary
	// email strings from filling the bounded table while retaining a separate
	// threshold for repeated attempts against a real account.
	accountReserved := false
	if err == nil {
		if retryAfter, allowed := s.loginAccountLimiter.reserve(accountKey, now); !allowed {
			s.loginIPLimiter.cancel(ipKey, time.Now())
			writeRateLimitResponse(w, retryAfter)
			return
		}
		accountReserved = true
	}

	passwordHash := user.PasswordHash
	if errors.Is(err, store.ErrNotFound) {
		passwordHash = s.dummyHash
	}
	passwordValid := password.Verify(passwordHash, request.Password)
	if errors.Is(err, store.ErrNotFound) || !passwordValid {
		s.loginIPLimiter.failure(ipKey, time.Now())
		if accountReserved {
			s.loginAccountLimiter.failure(accountKey, time.Now())
		}
		// Do not reveal whether the email exists.
		writeAPIError(w, http.StatusUnauthorized, "invalid_credentials", "Incorrect email or password.")
		return
	}

	token, err := newSessionToken()
	if err != nil {
		s.loginIPLimiter.cancel(ipKey, time.Now())
		if accountReserved {
			s.loginAccountLimiter.cancel(accountKey, time.Now())
		}
		s.logger.Error("create session token", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "The session could not be created.")
		return
	}
	expiresAt := time.Now().Add(s.sessionTTL)
	if err := s.store.CreateSession(r.Context(), hashSessionToken(token), user.ID, user.CredentialVersion, expiresAt); err != nil {
		if errors.Is(err, store.ErrCredentialsChanged) {
			s.loginIPLimiter.failure(ipKey, time.Now())
			if accountReserved {
				s.loginAccountLimiter.failure(accountKey, time.Now())
			}
			writeAPIError(w, http.StatusUnauthorized, "invalid_credentials", "Incorrect email or password.")
			return
		}
		s.loginIPLimiter.cancel(ipKey, time.Now())
		if accountReserved {
			s.loginAccountLimiter.cancel(accountKey, time.Now())
		}
		s.logger.Error("store session", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "Oturum kaydedilemedi.")
		return
	}

	s.loginIPLimiter.success(ipKey, false, time.Now())
	if accountReserved {
		s.loginAccountLimiter.success(accountKey, true, time.Now())
	}
	s.setSessionCookie(w, token, expiresAt)
	writeJSON(w, http.StatusOK, map[string]any{"user": user})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		if err := s.store.DeleteSession(r.Context(), hashSessionToken(cookie.Value)); err != nil {
			s.logger.Warn("delete session", "error", err)
		}
	}
	s.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleCurrentUser(w http.ResponseWriter, r *http.Request) {
	user, _ := userFromContext(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"user": user})
}

type changePasswordRequest struct {
	CurrentPassword string `json:"currentPassword"`
	NewPassword     string `json:"newPassword"`
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	user, _ := userFromContext(r.Context())
	var request changePasswordRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	if request.CurrentPassword == "" || request.NewPassword == "" {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", "Mevcut ve yeni parola zorunludur.")
		return
	}
	if !password.Verify(user.PasswordHash, request.CurrentPassword) {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", "The current password is incorrect.")
		return
	}
	if err := validateNewPassword(request.NewPassword); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	if request.CurrentPassword == request.NewPassword {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", "The new password must differ from the current password.")
		return
	}

	hash, err := password.Hash(request.NewPassword)
	if err != nil {
		s.internalError(w, "hash new password", err)
		return
	}
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized", "Session not found.")
		return
	}
	newToken, err := newSessionToken()
	if err != nil {
		s.logger.Error("create rotated session token", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "The session could not be created.")
		return
	}
	expiresAt := time.Now().Add(s.sessionTTL)
	if err := s.store.ChangePassword(
		r.Context(),
		user.ID,
		hash,
		hashSessionToken(cookie.Value),
		hashSessionToken(newToken),
		expiresAt,
	); err != nil {
		if errors.Is(err, store.ErrCredentialsChanged) {
			s.clearSessionCookie(w)
			writeAPIError(w, http.StatusUnauthorized, "unauthorized", "Oturumunuz sona erdi.")
			return
		}
		s.internalError(w, "change password", err)
		return
	}

	s.setSessionCookie(w, newToken, expiresAt)
	user.MustChangePassword = false
	writeJSON(w, http.StatusOK, map[string]any{"user": user})
}

func validateNewPassword(value string) error {
	if err := password.Validate(value); err != nil {
		if errors.Is(err, password.ErrTooShort) {
			return errors.New("The new password must be at least 12 characters.")
		}
		if errors.Is(err, password.ErrTooLong) {
			return errors.New("Yeni parola en fazla 128 karakter olabilir.")
		}
		return err
	}
	return nil
}

func (s *Server) handleListProxyHosts(w http.ResponseWriter, r *http.Request) {
	hosts, err := s.store.ListProxyHosts(r.Context())
	if err != nil {
		s.internalError(w, "list proxy hosts", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": hosts})
}

func (s *Server) handleGetProxyHost(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	host, err := s.store.ProxyHostByID(r.Context(), id)
	if err != nil {
		s.storeError(w, "get proxy host", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"host": host})
}

type proxyHostRequest struct {
	NodeID           *int64               `json:"nodeId"`
	Name             string               `json:"name"`
	DomainNames      []string             `json:"domainNames"`
	ForwardScheme    string               `json:"forwardScheme"`
	ForwardHost      string               `json:"forwardHost"`
	ForwardPort      int                  `json:"forwardPort"`
	WebSocketEnabled *bool                `json:"websocketEnabled"`
	Enabled          *bool                `json:"enabled"`
	CertificateID    *int64               `json:"certificateId"`
	ForceSSL         *bool                `json:"forceSSL"`
	AccessListID     *int64               `json:"accessListId"`
	AdvancedConfig   *string              `json:"advancedConfig"`
	CustomHeaders    *[]model.ProxyHeader `json:"customHeaders"`
}

func (s *Server) handleCreateProxyHost(w http.ResponseWriter, r *http.Request) {
	var request proxyHostRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}

	enabled := true
	if request.Enabled != nil {
		enabled = *request.Enabled
	}
	advancedConfig := ""
	if request.AdvancedConfig != nil {
		advancedConfig = *request.AdvancedConfig
	}
	var customHeaders []model.ProxyHeader
	if request.CustomHeaders != nil {
		customHeaders = *request.CustomHeaders
	}
	webSocketEnabled := false
	if request.WebSocketEnabled != nil {
		webSocketEnabled = *request.WebSocketEnabled
	}
	var certificateID *int64
	if request.CertificateID != nil && *request.CertificateID > 0 {
		value := *request.CertificateID
		certificateID = &value
	}
	forceSSL := false
	if request.ForceSSL != nil {
		forceSSL = *request.ForceSSL
	}
	var accessListID *int64
	if request.AccessListID != nil && *request.AccessListID > 0 {
		value := *request.AccessListID
		accessListID = &value
	}
	nodeID := int64(0)
	if request.NodeID != nil {
		if *request.NodeID < 0 {
			writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", "nodeId must not be negative")
			return
		}
		nodeID = *request.NodeID
	}
	host := model.ProxyHost{
		NodeID:           nodeID,
		Name:             request.Name,
		DomainNames:      request.DomainNames,
		ForwardScheme:    request.ForwardScheme,
		ForwardHost:      request.ForwardHost,
		ForwardPort:      request.ForwardPort,
		WebSocketEnabled: webSocketEnabled,
		Enabled:          enabled,
		CertificateID:    certificateID,
		ForceSSL:         forceSSL,
		AccessListID:     accessListID,
		AdvancedConfig:   advancedConfig,
		CustomHeaders:    customHeaders,
	}
	if err := proxyhost.Validate(&host); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}

	s.mutationMu.Lock()
	defer s.mutationMu.Unlock()

	if err := s.validateHostCertificate(r.Context(), &host); err != nil {
		s.writeHostCertificateError(w, err)
		return
	}
	if err := s.validateHostAccessList(r.Context(), &host); err != nil {
		s.writeHostCertificateError(w, err)
		return
	}
	if err := s.validateHostNode(r.Context(), &host); err != nil {
		s.writeHostCertificateError(w, err)
		return
	}
	if err := s.validateNginxCandidate(r.Context(), host); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "nginx_validation_error", err.Error())
		return
	}

	created, err := s.store.CreateProxyHost(r.Context(), host)
	if err != nil {
		s.storeError(w, "create proxy host", err)
		return
	}
	warning := combineWarnings(s.applyNginx(r.Context()), s.syncEdgeNodes(r.Context(), created.NodeID))
	writeJSON(w, http.StatusCreated, map[string]any{"host": created, "warning": warning})
}

func (s *Server) handleUpdateProxyHost(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var request proxyHostRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}

	s.mutationMu.Lock()
	defer s.mutationMu.Unlock()

	existing, err := s.store.ProxyHostByID(r.Context(), id)
	if err != nil {
		s.storeError(w, "get proxy host", err)
		return
	}
	enabled := existing.Enabled
	if request.Enabled != nil {
		enabled = *request.Enabled
	}
	webSocketEnabled := existing.WebSocketEnabled
	if request.WebSocketEnabled != nil {
		webSocketEnabled = *request.WebSocketEnabled
	}
	advancedConfig := existing.AdvancedConfig
	if request.AdvancedConfig != nil {
		advancedConfig = *request.AdvancedConfig
	}
	customHeaders := existing.CustomHeaders
	if request.CustomHeaders != nil {
		customHeaders = *request.CustomHeaders
	}
	certificateID := existing.CertificateID
	if request.CertificateID != nil {
		if *request.CertificateID <= 0 {
			certificateID = nil
		} else {
			value := *request.CertificateID
			certificateID = &value
		}
	} else if existing.CertificateID != nil {
		value := *existing.CertificateID
		certificateID = &value
	}
	forceSSL := existing.ForceSSL
	if certificateID == nil {
		forceSSL = false
	}
	if request.ForceSSL != nil {
		forceSSL = *request.ForceSSL
	}
	accessListID := existing.AccessListID
	if request.AccessListID != nil {
		if *request.AccessListID <= 0 {
			accessListID = nil
		} else {
			value := *request.AccessListID
			accessListID = &value
		}
	} else if existing.AccessListID != nil {
		value := *existing.AccessListID
		accessListID = &value
	}
	nodeID := existing.NodeID
	if request.NodeID != nil {
		if *request.NodeID < 0 {
			writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", "nodeId must not be negative")
			return
		}
		nodeID = *request.NodeID
	}
	host := model.ProxyHost{
		ID:               id,
		NodeID:           nodeID,
		Name:             request.Name,
		DomainNames:      request.DomainNames,
		ForwardScheme:    request.ForwardScheme,
		ForwardHost:      request.ForwardHost,
		ForwardPort:      request.ForwardPort,
		WebSocketEnabled: webSocketEnabled,
		Enabled:          enabled,
		CertificateID:    certificateID,
		ForceSSL:         forceSSL,
		AccessListID:     accessListID,
		AdvancedConfig:   advancedConfig,
		CustomHeaders:    customHeaders,
	}
	if err := proxyhost.Validate(&host); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	if err := s.validateHostCertificate(r.Context(), &host); err != nil {
		s.writeHostCertificateError(w, err)
		return
	}
	if err := s.validateHostAccessList(r.Context(), &host); err != nil {
		s.writeHostCertificateError(w, err)
		return
	}
	if err := s.validateHostNode(r.Context(), &host); err != nil {
		s.writeHostCertificateError(w, err)
		return
	}
	if err := s.validateNginxCandidate(r.Context(), host); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "nginx_validation_error", err.Error())
		return
	}

	updated, err := s.store.UpdateProxyHost(r.Context(), host)
	if err != nil {
		s.storeError(w, "update proxy host", err)
		return
	}
	warning := combineWarnings(
		s.applyNginx(r.Context()),
		s.syncEdgeNodes(r.Context(), existing.NodeID, updated.NodeID),
	)
	writeJSON(w, http.StatusOK, map[string]any{"host": updated, "warning": warning})
}

func (s *Server) handleDeleteProxyHost(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	s.mutationMu.Lock()
	defer s.mutationMu.Unlock()

	existing, err := s.store.ProxyHostByID(r.Context(), id)
	if err != nil {
		s.storeError(w, "get proxy host", err)
		return
	}
	if err := s.store.DeleteProxyHost(r.Context(), id); err != nil {
		s.storeError(w, "delete proxy host", err)
		return
	}
	warning := combineWarnings(
		s.applyNginx(r.Context()),
		s.syncEdgeNodes(r.Context(), existing.NodeID),
	)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "warning": warning})
}

func (s *Server) acmeConfigured() bool {
	if s.certificateIssuer == nil {
		return false
	}
	if configurable, ok := s.certificateIssuer.(interface{ Configured() bool }); ok {
		return configurable.Configured()
	}
	return true
}

func (s *Server) handleListCertificates(w http.ResponseWriter, r *http.Request) {
	certificates, err := s.store.ListCertificates(r.Context())
	if err != nil {
		s.internalError(w, "list certificates", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":          certificates,
		"acmeConfigured": s.acmeConfigured(),
	})
}

func (s *Server) handleGetCertificate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	certificate, err := s.store.CertificateByID(r.Context(), id)
	if err != nil {
		s.storeError(w, "get certificate", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"certificate": certificate})
}

type certificateRequest struct {
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
	Email   string   `json:"email"`
}

func (s *Server) handleCreateCertificate(w http.ResponseWriter, r *http.Request) {
	var request certificateRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	name := strings.TrimSpace(request.Name)
	if name == "" {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", "certificate name is required")
		return
	}
	if len(name) > 120 {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", "certificate name must be at most 120 characters")
		return
	}
	domains, err := certificate.ValidateDomains(request.Domains)
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	email, err := certificate.ValidateEmail(request.Email)
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	if !s.acmeConfigured() {
		writeAPIError(w, http.StatusServiceUnavailable, "acme_not_configured", "Cloudflare ACME DNS validation is not configured. Set QUIETGATEWAY_CLOUDFLARE_API_TOKEN.")
		return
	}
	if s.dataDir == "" {
		writeAPIError(w, http.StatusInternalServerError, "certificate_storage_unavailable", "Certificate data directory is not configured.")
		return
	}

	s.certificateMu.Lock()
	defer s.certificateMu.Unlock()

	created, err := s.store.CreateCertificate(r.Context(), model.Certificate{
		Name:     name,
		Domains:  domains,
		Email:    email,
		Provider: certificate.ProviderCloudflare,
		Status:   certificate.StatusPending,
	})
	if err != nil {
		s.storeError(w, "create certificate", err)
		return
	}
	issued, err := s.issueCertificateLocked(r.Context(), created)
	if err != nil {
		s.writeCertificateIssueError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"certificate": issued})
}

type customCertificateRequest struct {
	Name           string `json:"name"`
	CertificatePEM string `json:"certificatePem"`
	PrivateKeyPEM  string `json:"privateKeyPem"`
}

func (s *Server) handleCreateCustomCertificate(w http.ResponseWriter, r *http.Request) {
	if s.dataDir == "" {
		writeAPIError(w, http.StatusInternalServerError, "certificate_storage_unavailable", "Certificate data directory is not configured.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var request customCertificateRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	name := strings.TrimSpace(request.Name)
	if name == "" {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", "certificate name is required")
		return
	}
	if len(name) > 120 {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", "certificate name must be at most 120 characters")
		return
	}
	bundle, domains, err := certificate.ParseCustomBundle([]byte(request.CertificatePEM), []byte(request.PrivateKeyPEM))
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}

	s.certificateMu.Lock()
	defer s.certificateMu.Unlock()

	notBefore := bundle.NotBefore
	notAfter := bundle.NotAfter
	created, err := s.store.CreateCertificate(r.Context(), model.Certificate{
		Name:      name,
		Domains:   domains,
		Email:     "",
		Provider:  certificate.ProviderCustom,
		Status:    certificate.StatusPending,
		NotBefore: &notBefore,
		NotAfter:  &notAfter,
	})
	if err != nil {
		s.storeError(w, "create custom certificate", err)
		return
	}
	certificatePath, privateKeyPath, err := certificate.WriteBundle(s.dataDir, created.ID, bundle)
	if err != nil {
		_ = s.store.DeleteCertificate(context.Background(), created.ID)
		writeAPIError(w, http.StatusInternalServerError, "certificate_storage_unavailable", "Certificate files could not be stored.")
		return
	}
	created.Status = certificate.StatusIssued
	created.CertificatePath = certificatePath
	created.PrivateKeyPath = privateKeyPath
	created.NotBefore = &notBefore
	created.NotAfter = &notAfter
	created.LastError = ""
	updated, err := s.store.UpdateCertificate(r.Context(), created)
	if err != nil {
		_ = certificate.RemoveBundle(s.dataDir, created.ID)
		_ = s.store.DeleteCertificate(context.Background(), created.ID)
		s.storeError(w, "store custom certificate", err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"certificate": updated})
}

func (s *Server) handleDeleteCertificate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	s.certificateMu.Lock()
	defer s.certificateMu.Unlock()
	s.mutationMu.Lock()
	defer s.mutationMu.Unlock()

	if _, err := s.store.CertificateByID(r.Context(), id); err != nil {
		s.storeError(w, "get certificate", err)
		return
	}
	if err := s.store.DeleteCertificate(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeAPIError(w, http.StatusConflict, "certificate_in_use", "The certificate is used by a proxy host; remove the host assignment first.")
			return
		}
		s.storeError(w, "delete certificate", err)
		return
	}
	if s.dataDir != "" {
		if err := certificate.RemoveBundle(s.dataDir, id); err != nil {
			s.logger.Warn("remove certificate files", "id", id, "error", err)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleRenewCertificate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if !s.acmeConfigured() {
		writeAPIError(w, http.StatusServiceUnavailable, "acme_not_configured", "Cloudflare ACME DNS validation is not configured.")
		return
	}
	if s.dataDir == "" {
		writeAPIError(w, http.StatusInternalServerError, "certificate_storage_unavailable", "Certificate data directory is not configured.")
		return
	}

	s.certificateMu.Lock()
	defer s.certificateMu.Unlock()

	existing, err := s.store.CertificateByID(r.Context(), id)
	if err != nil {
		s.storeError(w, "get certificate", err)
		return
	}
	if existing.Provider == certificate.ProviderCustom {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", "Custom certificates cannot be renewed automatically; upload a new certificate.")
		return
	}
	renewed, err := s.issueCertificateLocked(r.Context(), existing)
	if err != nil {
		s.writeCertificateIssueError(w, err)
		return
	}
	warning := ""
	if s.nginx != nil && s.nginx.Enabled() {
		s.mutationMu.Lock()
		warning = s.applyNginx(r.Context())
		s.mutationMu.Unlock()
	}
	hosts, _ := s.store.ListProxyHosts(r.Context())
	nodeWarning := s.syncEdgeNodes(r.Context(), extractHostNodeIDs(hosts, &renewed.ID, nil)...)
	warning = combineWarnings(warning, nodeWarning)
	writeJSON(w, http.StatusOK, map[string]any{"certificate": renewed, "warning": warning})
}

func (s *Server) issueCertificateLocked(parent context.Context, cert model.Certificate) (model.Certificate, error) {
	if !s.acmeConfigured() {
		return model.Certificate{}, certificate.ErrProviderNotConfigured
	}
	issueCtx, cancel := context.WithTimeout(context.WithoutCancel(parent), 6*time.Minute)
	defer cancel()

	bundle, err := s.certificateIssuer.Obtain(issueCtx, cert.Domains, cert.Email)
	if err != nil {
		s.recordCertificateFailure(cert, err)
		return model.Certificate{}, err
	}
	certificatePath, privateKeyPath, err := certificate.WriteBundle(s.dataDir, cert.ID, bundle)
	if err != nil {
		s.recordCertificateFailure(cert, err)
		return model.Certificate{}, fmt.Errorf("store certificate files: %w", err)
	}
	notBefore := bundle.NotBefore.UTC()
	notAfter := bundle.NotAfter.UTC()
	cert.Status = certificate.StatusIssued
	cert.CertificatePath = certificatePath
	cert.PrivateKeyPath = privateKeyPath
	cert.NotBefore = &notBefore
	cert.NotAfter = &notAfter
	cert.LastError = ""
	updateCtx, cancelUpdate := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelUpdate()
	updated, err := s.store.UpdateCertificate(updateCtx, cert)
	if err != nil {
		return model.Certificate{}, fmt.Errorf("record issued certificate: %w", err)
	}
	return updated, nil
}

func (s *Server) recordCertificateFailure(cert model.Certificate, cause error) {
	message := certificateErrorMessage(cause)
	cert.LastError = message
	if cert.Status != certificate.StatusIssued {
		cert.Status = certificate.StatusError
	}
	updateCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := s.store.UpdateCertificate(updateCtx, cert); err != nil {
		s.logger.Error("record certificate error", "id", cert.ID, "error", err)
	}
}

// RenewCertificates renews certificates expiring within 30 days.
func (s *Server) RenewCertificates(ctx context.Context) error {
	if !s.acmeConfigured() {
		return nil
	}
	s.certificateMu.Lock()
	defer s.certificateMu.Unlock()

	due, err := s.store.ListDueCertificates(ctx, time.Now().UTC().Add(30*24*time.Hour))
	if err != nil {
		return fmt.Errorf("list certificates due for renewal: %w", err)
	}
	var renewErrors []error
	renewed := 0
	for _, cert := range due {
		if cert.Provider == certificate.ProviderCustom {
			continue
		}
		if err := ctx.Err(); err != nil {
			renewErrors = append(renewErrors, err)
			break
		}
		updated, err := s.issueCertificateLocked(ctx, cert)
		if err != nil {
			s.logger.Error("renew certificate", "id", cert.ID, "error", err)
			renewErrors = append(renewErrors, fmt.Errorf("certificate %d: %w", cert.ID, err))
			continue
		}
		renewed++
		s.logger.Info("certificate renewed", "id", updated.ID, "not_after", updated.NotAfter)
		if hosts, listErr := s.store.ListProxyHosts(ctx); listErr == nil {
			s.syncEdgeNodes(ctx, extractHostNodeIDs(hosts, &updated.ID, nil)...)
		}
	}
	if renewed > 0 && s.nginx != nil && s.nginx.Enabled() {
		s.mutationMu.Lock()
		warning := s.applyNginx(ctx)
		s.mutationMu.Unlock()
		if warning != "" {
			s.logger.Error("apply nginx after certificate renewal", "warning", warning)
		}
	}
	return errors.Join(renewErrors...)
}

func (s *Server) writeCertificateIssueError(w http.ResponseWriter, err error) {
	if errors.Is(err, certificate.ErrProviderNotConfigured) {
		writeAPIError(w, http.StatusServiceUnavailable, "acme_not_configured", "Cloudflare ACME DNS validation is not configured.")
		return
	}
	// The full provider error (paths, account addresses, URLs) stays in the
	// server log; the HTTP response carries only a fixed message. The
	// certificate record keeps the redacted detail via
	// recordCertificateFailure so the panel still shows what went wrong.
	s.logger.Warn("certificate issuance failed", "error", err)
	writeAPIError(w, http.StatusBadGateway, "certificate_issue_failed", "Certificate issuance failed; check the server logs and the certificate's last error for details.")
}

// certificateErrorMessage turns an issuance failure into a client-facing
// message. Raw provider errors can carry internal paths, ACME account
// emails, and provider URLs, so those are redacted before the text is
// returned or stored on the certificate record; the full error belongs in
// the server log, not the API response.
func certificateErrorMessage(err error) string {
	message := strings.TrimSpace(err.Error())
	if message == "" {
		return "certificate issuance failed"
	}
	message = emailPattern.ReplaceAllString(message, "[redacted-email]")
	message = absolutePathPattern.ReplaceAllString(message, "[redacted-path]")
	message = urlQueryPattern.ReplaceAllString(message, "?[redacted]")
	runes := []rune(message)
	if len(runes) > 2000 {
		return string(runes[:2000]) + "..."
	}
	return message
}

var (
	// absolutePathPattern matches absolute filesystem paths of two or more
	// segments (for example /var/lib/quietgateway/secrets/wireguard.key).
	absolutePathPattern = regexp.MustCompile(`(?:/[A-Za-z0-9._-]+){2,}`)
	// emailPattern matches ACME account e-mail addresses.
	emailPattern = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	// urlQueryPattern redacts query strings that may embed provider
	// parameters while keeping the host for diagnostics.
	urlQueryPattern = regexp.MustCompile(`\?[^\s"']+`)
)

type systemInfoResponse struct {
	Version              string `json:"version"`
	DataDir              string `json:"dataDir"`
	NginxManaged         bool   `json:"nginxManaged"`
	NginxBinaryAvailable bool   `json:"nginxBinaryAvailable"`
	NginxConfig          string `json:"nginxConfig"`
	NginxGeneratedConfig string `json:"nginxGeneratedConfig"`
	NginxReady           bool   `json:"nginxReady"`
	VerifyUpstreamTLS    bool   `json:"verifyUpstreamTLS"`
}

func (s *Server) systemInfo() systemInfoResponse {
	info := systemInfoResponse{
		Version: s.version,
		DataDir: s.dataDir,
	}
	if s.nginx != nil {
		status := s.nginx.Status()
		info.NginxManaged = status.Managed
		info.NginxBinaryAvailable = status.BinaryAvailable
		info.NginxConfig = status.MainConfig
		info.NginxGeneratedConfig = status.GeneratedConfig
		info.NginxReady = status.Ready
		info.VerifyUpstreamTLS = status.VerifyUpstreamTLS
	}
	return info
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	s.settingsMu.RLock()
	values := s.settings.Values
	s.settingsMu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"settings": values,
		"system":   s.systemInfo(),
	})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var request settings.Update
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	s.certificateMu.Lock()
	defer s.certificateMu.Unlock()
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()

	updated, err := settings.Apply(r.Context(), s.store, s.dataDir, s.settingsDefaults, s.settings, request)
	if err != nil {
		if settings.IsValidationError(err) {
			writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
			return
		}
		s.internalError(w, "update settings", err)
		return
	}
	if configurable, ok := s.certificateIssuer.(certificate.ConfigurableIssuer); ok {
		configurable.Configure(updated.CloudflareToken, updated.ACMEStaging, updated.ACMEDNSResolvers)
	}
	s.settings = updated
	writeJSON(w, http.StatusOK, map[string]any{
		"settings": updated.Values,
		"system":   s.systemInfo(),
	})
}

type accessListRequest struct {
	Name       string                    `json:"name"`
	SatisfyAny *bool                     `json:"satisfyAny"`
	PassAuth   *bool                     `json:"passAuth"`
	Clients    *[]model.AccessListClient `json:"clients"`
	Users      *[]accessListUserRequest  `json:"users"`
}

type accessListUserRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *Server) handleListAccessLists(w http.ResponseWriter, r *http.Request) {
	lists, err := s.store.ListAccessLists(r.Context())
	if err != nil {
		s.internalError(w, "list access lists", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": lists})
}

func (s *Server) handleGetAccessList(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	list, err := s.store.AccessListByID(r.Context(), id)
	if err != nil {
		s.storeError(w, "get access list", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"accessList": list})
}

func (s *Server) handleCreateAccessList(w http.ResponseWriter, r *http.Request) {
	var request accessListRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	list, err := buildAccessList(request, nil)
	if err != nil {
		s.writeAccessListValidationError(w, err)
		return
	}
	if s.dataDir == "" {
		writeAPIError(w, http.StatusInternalServerError, "access_list_storage_unavailable", "Access list data directory is not configured.")
		return
	}

	s.mutationMu.Lock()
	defer s.mutationMu.Unlock()

	created, err := s.store.CreateAccessList(r.Context(), list)
	if err != nil {
		s.storeError(w, "create access list", err)
		return
	}
	if _, err := accesslist.WriteAuthFile(s.dataDir, created.ID, created.Users); err != nil {
		_ = s.store.DeleteAccessList(context.Background(), created.ID)
		s.internalError(w, "write access list auth file", err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"accessList": created})
}

func (s *Server) handleUpdateAccessList(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var request accessListRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	if s.dataDir == "" {
		writeAPIError(w, http.StatusInternalServerError, "access_list_storage_unavailable", "Access list data directory is not configured.")
		return
	}

	s.mutationMu.Lock()
	defer s.mutationMu.Unlock()

	existing, err := s.store.AccessListByID(r.Context(), id)
	if err != nil {
		s.storeError(w, "get access list", err)
		return
	}
	updatedList, err := buildAccessList(request, &existing)
	if err != nil {
		s.writeAccessListValidationError(w, err)
		return
	}
	updated, err := s.store.UpdateAccessList(r.Context(), updatedList)
	if err != nil {
		s.storeError(w, "update access list", err)
		return
	}
	if _, err := accesslist.WriteAuthFile(s.dataDir, updated.ID, updated.Users); err != nil {
		// Best-effort restoration keeps the database and generated auth file
		// consistent when writing the replacement file fails.
		_, _ = s.store.UpdateAccessList(context.Background(), existing)
		_, _ = accesslist.WriteAuthFile(s.dataDir, existing.ID, existing.Users)
		s.internalError(w, "write access list auth file", err)
		return
	}
	hosts, _ := s.store.ListProxyHosts(r.Context())
	warning := combineWarnings(
		s.applyNginx(r.Context()),
		s.syncEdgeNodes(r.Context(), extractHostNodeIDs(hosts, nil, &updated.ID)...),
	)
	writeJSON(w, http.StatusOK, map[string]any{"accessList": updated, "warning": warning})
}

func (s *Server) handleDeleteAccessList(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	s.mutationMu.Lock()
	defer s.mutationMu.Unlock()

	if _, err := s.store.AccessListByID(r.Context(), id); err != nil {
		s.storeError(w, "get access list", err)
		return
	}
	if err := s.store.DeleteAccessList(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeAPIError(w, http.StatusConflict, "access_list_in_use", "Access list is used by a proxy host; remove the host assignment first.")
			return
		}
		s.storeError(w, "delete access list", err)
		return
	}
	if s.dataDir != "" {
		if err := accesslist.RemoveAuthFiles(s.dataDir, id); err != nil {
			s.logger.Warn("remove access list auth files", "id", id, "error", err)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func buildAccessList(request accessListRequest, existing *model.AccessList) (model.AccessList, error) {
	var list model.AccessList
	if existing != nil {
		list = *existing
		list.Clients = append([]model.AccessListClient(nil), existing.Clients...)
		list.Users = append([]model.AccessListUser(nil), existing.Users...)
	} else {
		list.Clients = []model.AccessListClient{}
		list.Users = []model.AccessListUser{}
	}
	list.Name = request.Name
	if request.SatisfyAny != nil {
		list.SatisfyAny = *request.SatisfyAny
	}
	if request.PassAuth != nil {
		list.PassAuth = *request.PassAuth
	}
	if request.Clients != nil {
		list.Clients = append([]model.AccessListClient(nil), (*request.Clients)...)
	}
	if request.Users != nil {
		existingHashes := map[string]string{}
		for _, user := range list.Users {
			existingHashes[user.Username] = user.PasswordHash
		}
		users := []model.AccessListUser{}
		for _, item := range *request.Users {
			username := strings.TrimSpace(item.Username)
			if username == "" && item.Password == "" {
				continue
			}
			hash := existingHashes[username]
			if item.Password != "" {
				computed, err := accesslist.HashPassword(item.Password)
				if err != nil {
					return model.AccessList{}, err
				}
				hash = computed
			} else if hash == "" {
				return model.AccessList{}, &accesslist.ValidationError{
					Field:   "users",
					Message: fmt.Sprintf("password is required for new user %q", username),
				}
			}
			users = append(users, model.AccessListUser{Username: username, PasswordHash: hash})
		}
		list.Users = users
	}
	if err := accesslist.Validate(&list); err != nil {
		return model.AccessList{}, err
	}
	return list, nil
}

func (s *Server) writeAccessListValidationError(w http.ResponseWriter, err error) {
	if accesslist.IsValidationError(err) {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	s.internalError(w, "validate access list", err)
}

func (s *Server) validateHostAccessList(ctx context.Context, host *model.ProxyHost) error {
	if host.AccessListID == nil {
		host.AccessList = nil
		return nil
	}
	list, err := s.store.AccessListByID(ctx, *host.AccessListID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return &proxyhost.ValidationError{Field: "accessListId", Message: "assigned access list was not found"}
		}
		return fmt.Errorf("load assigned access list: %w", err)
	}
	if s.dataDir != "" {
		list.AuthFilePath, _ = accesslist.AuthFilePath(s.dataDir, list.ID)
	}
	if len(list.Users) > 0 {
		info, err := os.Stat(list.AuthFilePath)
		if err != nil || !info.Mode().IsRegular() {
			return &proxyhost.ValidationError{Field: "accessListId", Message: "access list authentication file is not accessible"}
		}
	}
	host.AccessList = &list
	return nil
}

func (s *Server) validateHostCertificate(ctx context.Context, host *model.ProxyHost) error {
	if host.CertificateID == nil {
		host.SSLCertificatePath = ""
		host.SSLPrivateKeyPath = ""
		return nil
	}
	certificateValue, err := s.store.CertificateByID(ctx, *host.CertificateID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return &proxyhost.ValidationError{Field: "certificateId", Message: "assigned SSL certificate was not found"}
		}
		return fmt.Errorf("load assigned certificate: %w", err)
	}
	if certificateValue.Status != certificate.StatusIssued || certificateValue.CertificatePath == "" || certificateValue.PrivateKeyPath == "" {
		return &proxyhost.ValidationError{Field: "certificateId", Message: "assigned SSL certificate is not issued"}
	}
	if !certificate.CoversAll(certificateValue.Domains, host.DomainNames) {
		return &proxyhost.ValidationError{Field: "certificateId", Message: fmt.Sprintf("certificate %q does not cover all proxy host domains", certificateValue.Name)}
	}
	if info, err := os.Stat(certificateValue.CertificatePath); err != nil || !info.Mode().IsRegular() {
		return &proxyhost.ValidationError{Field: "certificateId", Message: "certificate file is not accessible"}
	}
	if info, err := os.Stat(certificateValue.PrivateKeyPath); err != nil || !info.Mode().IsRegular() {
		return &proxyhost.ValidationError{Field: "certificateId", Message: "certificate private key is not accessible"}
	}
	host.SSLCertificatePath = certificateValue.CertificatePath
	host.SSLPrivateKeyPath = certificateValue.PrivateKeyPath
	return nil
}

func (s *Server) writeHostCertificateError(w http.ResponseWriter, err error) {
	if proxyhost.IsValidationError(err) {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	s.internalError(w, "validate proxy host certificate", err)
}

const maxImportUploadSize = 64 << 20

type importUpload struct {
	path    string
	hostIDs []int64
	cleanup func()
}

type importUploadError struct {
	status  int
	code    string
	message string
	err     error
}

func (e *importUploadError) Error() string {
	if e.err != nil {
		return e.message + ": " + e.err.Error()
	}
	return e.message
}

func receiveImportUpload(w http.ResponseWriter, r *http.Request, requireHosts bool) (importUpload, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxImportUploadSize+(2<<20))
	reader, err := r.MultipartReader()
	if err != nil {
		return importUpload{}, &importUploadError{status: http.StatusBadRequest, code: "invalid_import_request", message: "File upload requests must use multipart/form-data.", err: err}
	}
	file, err := os.CreateTemp("", "quietgateway-import-*.sqlite")
	if err != nil {
		return importUpload{}, &importUploadError{status: http.StatusInternalServerError, code: "import_storage_failed", message: "The temporary file could not be created.", err: err}
	}
	filePath := file.Name()
	success := false
	defer func() {
		if !success {
			_ = file.Close()
			_ = os.Remove(filePath)
		}
	}()

	haveFile := false
	var hostIDs []int64
	for {
		part, nextErr := reader.NextPart()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			return importUpload{}, importReadError(nextErr)
		}
		switch part.FormName() {
		case "file":
			if haveFile {
				_ = part.Close()
				return importUpload{}, &importUploadError{status: http.StatusBadRequest, code: "invalid_import_request", message: "Only one database file may be uploaded."}
			}
			written, copyErr := io.Copy(file, io.LimitReader(part, maxImportUploadSize+1))
			_ = part.Close()
			if copyErr != nil {
				return importUpload{}, importReadError(copyErr)
			}
			if written == 0 {
				return importUpload{}, &importUploadError{status: http.StatusBadRequest, code: "invalid_import_request", message: "The uploaded database file is empty."}
			}
			if written > maxImportUploadSize {
				return importUpload{}, &importUploadError{status: http.StatusRequestEntityTooLarge, code: "request_too_large", message: "The database file exceeds the allowed size."}
			}
			if err := file.Sync(); err != nil {
				return importUpload{}, &importUploadError{status: http.StatusInternalServerError, code: "import_storage_failed", message: "The temporary file could not be saved.", err: err}
			}
			if err := file.Close(); err != nil {
				return importUpload{}, &importUploadError{status: http.StatusInternalServerError, code: "import_storage_failed", message: "The temporary file could not be closed.", err: err}
			}
			haveFile = true
		case "hostIds":
			data, readErr := io.ReadAll(io.LimitReader(part, (1<<20)+1))
			_ = part.Close()
			if readErr != nil {
				return importUpload{}, importReadError(readErr)
			}
			if len(data) > 1<<20 {
				return importUpload{}, &importUploadError{status: http.StatusBadRequest, code: "invalid_import_request", message: "The selected host list exceeds the allowed size."}
			}
			var parsed []int64
			if err := json.Unmarshal(data, &parsed); err != nil {
				return importUpload{}, &importUploadError{status: http.StatusBadRequest, code: "invalid_import_request", message: "The selected host list is invalid.", err: err}
			}
			seen := make(map[int64]bool, len(parsed))
			for _, id := range parsed {
				if id <= 0 {
					return importUpload{}, &importUploadError{status: http.StatusBadRequest, code: "invalid_import_request", message: "A selected host number is invalid."}
				}
				if seen[id] {
					continue
				}
				seen[id] = true
				hostIDs = append(hostIDs, id)
			}
		default:
			_ = part.Close()
		}
	}
	if !haveFile {
		return importUpload{}, &importUploadError{status: http.StatusBadRequest, code: "invalid_import_request", message: "No Nginx Proxy Manager database file was provided."}
	}
	if requireHosts && len(hostIDs) == 0 {
		return importUpload{}, &importUploadError{status: http.StatusUnprocessableEntity, code: "validation_error", message: "Select at least one proxy host to import."}
	}
	success = true
	return importUpload{
		path:    filePath,
		hostIDs: hostIDs,
		cleanup: func() { _ = os.Remove(filePath) },
	}, nil
}

func importReadError(err error) error {
	var maxBytesError *http.MaxBytesError
	if errors.As(err, &maxBytesError) {
		return &importUploadError{status: http.StatusRequestEntityTooLarge, code: "request_too_large", message: "The upload exceeds the allowed size."}
	}
	return &importUploadError{status: http.StatusBadRequest, code: "invalid_import_request", message: "The upload could not be read.", err: err}
}

func writeImportUploadError(w http.ResponseWriter, err error) {
	var uploadErr *importUploadError
	if errors.As(err, &uploadErr) {
		writeAPIError(w, uploadErr.status, uploadErr.code, uploadErr.message)
		return
	}
	writeAPIError(w, http.StatusBadRequest, "invalid_import_request", err.Error())
}

func (s *Server) certificateAccountEmail(r *http.Request) string {
	s.settingsMu.RLock()
	configuredEmail := s.settings.ACMEEmail
	s.settingsMu.RUnlock()
	if configuredEmail != "" {
		if email, err := certificate.ValidateEmail(configuredEmail); err == nil {
			return email
		}
	}
	if user, ok := userFromContext(r.Context()); ok {
		if email, err := certificate.ValidateEmail(user.Email); err == nil {
			return email
		}
	}
	return "admin@example.com"
}

func (s *Server) handlePreviewNPMImport(w http.ResponseWriter, r *http.Request) {
	upload, err := receiveImportUpload(w, r, false)
	if err != nil {
		writeImportUploadError(w, err)
		return
	}
	defer upload.cleanup()

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	report, err := npmimport.Run(ctx, s.store, npmimport.Options{
		SourcePath:   upload.path,
		DataDir:      s.dataDir,
		DefaultEmail: s.certificateAccountEmail(r),
		DryRun:       true,
	})
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "import_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleCommitNPMImport(w http.ResponseWriter, r *http.Request) {
	if s.dataDir == "" {
		writeAPIError(w, http.StatusInternalServerError, "import_storage_failed", "Certificate data directory is not configured.")
		return
	}
	upload, err := receiveImportUpload(w, r, true)
	if err != nil {
		writeImportUploadError(w, err)
		return
	}
	defer upload.cleanup()

	s.certificateMu.Lock()
	defer s.certificateMu.Unlock()
	s.mutationMu.Lock()
	defer s.mutationMu.Unlock()

	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Minute)
	defer cancel()
	report, err := npmimport.Run(ctx, s.store, npmimport.Options{
		SourcePath:      upload.path,
		DataDir:         s.dataDir,
		DefaultEmail:    s.certificateAccountEmail(r),
		DryRun:          false,
		SelectedHostIDs: upload.hostIDs,
	})
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "import_error", err.Error())
		return
	}
	warning := ""
	if s.nginx != nil && s.nginx.Enabled() {
		warning = s.applyNginx(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{"report": report, "warning": warning})
}

func (s *Server) handleNginxStatus(w http.ResponseWriter, r *http.Request) {
	// Keep status reads consistent with the database-to-Nginx apply window.
	s.mutationMu.Lock()
	defer s.mutationMu.Unlock()

	if s.nginx == nil {
		writeJSON(w, http.StatusOK, map[string]any{"status": nginx.Status{Managed: false}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": s.nginx.Status()})
}

func (s *Server) handleNginxReload(w http.ResponseWriter, r *http.Request) {
	if s.nginx == nil || !s.nginx.Enabled() {
		writeAPIError(w, http.StatusBadRequest, "nginx_disabled", "Nginx management is disabled.")
		return
	}

	// Keep the snapshot and its apply atomic with respect to proxy-host
	// mutations. Without this shared lock, a reload could publish a stale
	// snapshot after a concurrent CRUD operation has already applied a newer
	// configuration.
	s.mutationMu.Lock()
	defer s.mutationMu.Unlock()

	hosts, err := s.store.ListProxyHosts(r.Context())
	if err != nil {
		s.internalError(w, "list proxy hosts for nginx", err)
		return
	}
	if err := s.nginx.Apply(r.Context(), localProxyHosts(hosts)); err != nil {
		s.logger.Error("reload nginx", "error", err)
		writeAPIError(w, http.StatusBadGateway, "nginx_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) validateHostNode(ctx context.Context, host *model.ProxyHost) error {
	if host.NodeID == 0 {
		return nil
	}
	if host.NodeID < 0 {
		return &proxyhost.ValidationError{Field: "nodeId", Message: "assigned edge node is invalid"}
	}
	if _, err := s.store.EdgeNodeByID(ctx, host.NodeID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return &proxyhost.ValidationError{Field: "nodeId", Message: "assigned edge node was not found"}
		}
		return fmt.Errorf("load assigned edge node: %w", err)
	}
	return nil
}

func combineWarnings(warnings ...string) string {
	parts := make([]string, 0, len(warnings))
	for _, warning := range warnings {
		if strings.TrimSpace(warning) != "" {
			parts = append(parts, warning)
		}
	}
	return strings.Join(parts, "; ")
}

func (s *Server) validateNginxCandidate(ctx context.Context, candidate model.ProxyHost) error {
	if s.nginx == nil || !s.nginx.Enabled() {
		return nil
	}
	// Remote edge hosts are validated and applied on the node itself.
	if candidate.NodeID != 0 {
		return nil
	}
	validationCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	allHosts, err := s.store.ListProxyHosts(validationCtx)
	if err != nil {
		return fmt.Errorf("list proxy hosts for nginx validation: %w", err)
	}
	hosts := localProxyHosts(allHosts)
	replaced := false
	for index := range hosts {
		if candidate.ID != 0 && hosts[index].ID == candidate.ID {
			hosts[index] = candidate
			replaced = true
			break
		}
	}
	if !replaced {
		hosts = append(hosts, candidate)
	}
	if err := s.nginx.Validate(validationCtx, hosts); err != nil {
		return fmt.Errorf("nginx rejected the candidate configuration: %w", err)
	}
	return nil
}

func (s *Server) applyNginx(ctx context.Context) string {
	if s.nginx == nil {
		return ""
	}
	applyCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()

	allHosts, err := s.store.ListProxyHosts(applyCtx)
	if err != nil {
		s.logger.Error("list proxy hosts for nginx apply", "error", err)
		return "The proxy host was saved; however, the Nginx configuration could not be generated."
	}
	if err := s.nginx.Apply(applyCtx, localProxyHosts(allHosts)); err != nil {
		s.logger.Error("apply nginx configuration", "error", err)
		return "Saved; however, the Nginx configuration could not be applied: " + err.Error()
	}
	return ""
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookieName)
		if err != nil || cookie.Value == "" {
			writeAPIError(w, http.StatusUnauthorized, "unauthorized", "Please sign in.")
			return
		}

		user, err := s.store.UserBySessionHash(r.Context(), hashSessionToken(cookie.Value))
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				s.logger.Error("resolve session", "error", err)
				writeAPIError(w, http.StatusInternalServerError, "internal_error", "Session could not be verified.")
				return
			}
			s.clearSessionCookie(w)
			writeAPIError(w, http.StatusUnauthorized, "unauthorized", "Oturumunuz sona erdi.")
			return
		}

		ctx := context.WithValue(r.Context(), userContextKey{}, user)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) requirePasswordChanged(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, ok := userFromContext(r.Context())
		if !ok {
			writeAPIError(w, http.StatusUnauthorized, "unauthorized", "Please sign in.")
			return
		}
		if user.MustChangePassword {
			writeAPIError(w, http.StatusPreconditionRequired, "password_change_required", "You must change your password before continuing.")
			return
		}
		next(w, r)
	}
}

func (s *Server) withStateChange(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			parsed, err := url.Parse(origin)
			if err != nil || !strings.EqualFold(parsed.Host, r.Host) {
				writeAPIError(w, http.StatusForbidden, "invalid_origin", "The request origin could not be verified.")
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string, expiresAt time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  expiresAt,
		MaxAge:   int(s.sessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   s.secureCookie,
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.secureCookie,
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		recorder := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(recorder, r)
		status := recorder.status
		if status == 0 {
			status = http.StatusOK
		}
		s.logger.Info("http request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", status,
			"duration", time.Since(started).String(),
			"remote", r.RemoteAddr,
		)
	})
}

func (s *Server) recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				s.logger.Error("panic recovered", "error", recovered)
				writeAPIError(w, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) storeError(w http.ResponseWriter, operation string, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "not_found", "Record not found.")
	case errors.Is(err, store.ErrConflict):
		writeAPIError(w, http.StatusConflict, "conflict", "This domain is already used by another proxy host.")
	default:
		s.internalError(w, operation, err)
	}
}

func (s *Server) internalError(w http.ResponseWriter, operation string, err error) {
	s.logger.Error(operation, "error", err)
	writeAPIError(w, http.StatusInternalServerError, "internal_error", "The operation could not be completed.")
}

type userContextKey struct{}

func userFromContext(ctx context.Context) (model.User, bool) {
	user, ok := ctx.Value(userContextKey{}).(model.User)
	return user, ok
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	value := r.PathValue("id")
	id, err := strconv.ParseInt(value, 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_id", "Invalid record ID.")
		return 0, false
	}
	return id, true
}

func decodeJSON(w http.ResponseWriter, r *http.Request, destination any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(destination); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("JSON body must not be empty")
		}
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("JSON body may contain only one object")
	}
	return nil
}

func writeDecodeError(w http.ResponseWriter, err error) {
	var maxBytesError *http.MaxBytesError
	if errors.As(err, &maxBytesError) {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "request_too_large", "The request body exceeds the allowed size.")
		return
	}
	writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Vary", "Cookie")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		slog.Default().Error("write json response", "error", err)
	}
}

func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}

func newSessionToken() (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(bytes), nil
}

func hashSessionToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}
