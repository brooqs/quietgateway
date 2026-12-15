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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/brooqs/npm-go/internal/model"
	"github.com/brooqs/npm-go/internal/nginx"
	"github.com/brooqs/npm-go/internal/password"
	"github.com/brooqs/npm-go/internal/proxyhost"
	"github.com/brooqs/npm-go/internal/store"
	"github.com/brooqs/npm-go/internal/ui"
)

const (
	sessionCookieName = "npm_go_session"
	maxRequestBody    = 1 << 20
)

// Options configures the HTTP server.
type Options struct {
	Store          store.Store
	Nginx          *nginx.Manager
	Logger         *slog.Logger
	SessionTTL     time.Duration
	SecureCookie   bool
	TrustedProxies []string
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
	dummyHash, err := password.Hash("npm-go-invalid-password-placeholder")
	if err != nil {
		logger.Error("generate dummy password hash", "error", err)
	}
	trustedProxies, proxyErr := parseTrustedProxies(options.TrustedProxies)
	if proxyErr != nil {
		logger.Error("parse trusted proxies", "error", proxyErr)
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
	}
}

// Handler returns the complete HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("POST /api/auth/login", s.withStateChange(s.handleLogin))
	mux.HandleFunc("POST /api/auth/logout", s.withStateChange(s.handleLogout))
	mux.HandleFunc("GET /api/auth/me", s.requireAuth(s.handleCurrentUser))
	mux.HandleFunc("POST /api/auth/password", s.requireAuth(s.withStateChange(s.handleChangePassword)))

	mux.HandleFunc("GET /api/proxy-hosts", s.requireAuth(s.requirePasswordChanged(s.handleListProxyHosts)))
	mux.HandleFunc("POST /api/proxy-hosts", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleCreateProxyHost))))
	mux.HandleFunc("GET /api/proxy-hosts/{id}", s.requireAuth(s.requirePasswordChanged(s.handleGetProxyHost)))
	mux.HandleFunc("PUT /api/proxy-hosts/{id}", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleUpdateProxyHost))))
	mux.HandleFunc("DELETE /api/proxy-hosts/{id}", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleDeleteProxyHost))))

	mux.HandleFunc("GET /api/nginx/status", s.requireAuth(s.requirePasswordChanged(s.handleNginxStatus)))
	mux.HandleFunc("POST /api/nginx/reload", s.requireAuth(s.requirePasswordChanged(s.withStateChange(s.handleNginxReload))))

	embeddedUI := ui.Handler()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
			writeAPIError(w, http.StatusNotFound, "not_found", "API endpoint bulunamadı.")
			return
		}
		embeddedUI.ServeHTTP(w, r)
	})

	return s.recoverPanic(s.securityHeaders(s.logRequests(mux)))
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"service": "npm-go",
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
		writeAPIError(w, http.StatusBadRequest, "validation_error", "Geçerli bir e-posta ve parola zorunludur.")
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
		writeAPIError(w, http.StatusUnauthorized, "invalid_credentials", "E-posta veya parola hatalı.")
		return
	}

	token, err := newSessionToken()
	if err != nil {
		s.loginIPLimiter.cancel(ipKey, time.Now())
		if accountReserved {
			s.loginAccountLimiter.cancel(accountKey, time.Now())
		}
		s.logger.Error("create session token", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "Oturum oluşturulamadı.")
		return
	}
	expiresAt := time.Now().Add(s.sessionTTL)
	if err := s.store.CreateSession(r.Context(), hashSessionToken(token), user.ID, user.CredentialVersion, expiresAt); err != nil {
		if errors.Is(err, store.ErrCredentialsChanged) {
			s.loginIPLimiter.failure(ipKey, time.Now())
			if accountReserved {
				s.loginAccountLimiter.failure(accountKey, time.Now())
			}
			writeAPIError(w, http.StatusUnauthorized, "invalid_credentials", "E-posta veya parola hatalı.")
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
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", "Mevcut parola hatalı.")
		return
	}
	if err := validateNewPassword(request.NewPassword); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	if request.CurrentPassword == request.NewPassword {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", "Yeni parola mevcut paroladan farklı olmalıdır.")
		return
	}

	hash, err := password.Hash(request.NewPassword)
	if err != nil {
		s.internalError(w, "hash new password", err)
		return
	}
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized", "Oturum bulunamadı.")
		return
	}
	newToken, err := newSessionToken()
	if err != nil {
		s.logger.Error("create rotated session token", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "Oturum oluşturulamadı.")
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
			return errors.New("Yeni parola en az 12 karakter olmalıdır.")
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
	Name             string               `json:"name"`
	DomainNames      []string             `json:"domainNames"`
	ForwardScheme    string               `json:"forwardScheme"`
	ForwardHost      string               `json:"forwardHost"`
	ForwardPort      int                  `json:"forwardPort"`
	WebSocketEnabled *bool                `json:"websocketEnabled"`
	Enabled          *bool                `json:"enabled"`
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
	host := model.ProxyHost{
		Name:             request.Name,
		DomainNames:      request.DomainNames,
		ForwardScheme:    request.ForwardScheme,
		ForwardHost:      request.ForwardHost,
		ForwardPort:      request.ForwardPort,
		WebSocketEnabled: webSocketEnabled,
		Enabled:          enabled,
		AdvancedConfig:   advancedConfig,
		CustomHeaders:    customHeaders,
	}
	if err := proxyhost.Validate(&host); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}

	s.mutationMu.Lock()
	defer s.mutationMu.Unlock()

	if err := s.validateNginxCandidate(r.Context(), host); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "nginx_validation_error", err.Error())
		return
	}

	created, err := s.store.CreateProxyHost(r.Context(), host)
	if err != nil {
		s.storeError(w, "create proxy host", err)
		return
	}
	warning := s.applyNginx(r.Context())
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
	host := model.ProxyHost{
		ID:               id,
		Name:             request.Name,
		DomainNames:      request.DomainNames,
		ForwardScheme:    request.ForwardScheme,
		ForwardHost:      request.ForwardHost,
		ForwardPort:      request.ForwardPort,
		WebSocketEnabled: webSocketEnabled,
		Enabled:          enabled,
		AdvancedConfig:   advancedConfig,
		CustomHeaders:    customHeaders,
	}
	if err := proxyhost.Validate(&host); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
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
	warning := s.applyNginx(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"host": updated, "warning": warning})
}

func (s *Server) handleDeleteProxyHost(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	s.mutationMu.Lock()
	defer s.mutationMu.Unlock()

	if err := s.store.DeleteProxyHost(r.Context(), id); err != nil {
		s.storeError(w, "delete proxy host", err)
		return
	}
	warning := s.applyNginx(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "warning": warning})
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
		writeAPIError(w, http.StatusBadRequest, "nginx_disabled", "Nginx yönetimi kapalı.")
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
	if err := s.nginx.Apply(r.Context(), hosts); err != nil {
		s.logger.Error("reload nginx", "error", err)
		writeAPIError(w, http.StatusBadGateway, "nginx_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) validateNginxCandidate(ctx context.Context, candidate model.ProxyHost) error {
	if s.nginx == nil || !s.nginx.Enabled() {
		return nil
	}
	validationCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	hosts, err := s.store.ListProxyHosts(validationCtx)
	if err != nil {
		return fmt.Errorf("list proxy hosts for nginx validation: %w", err)
	}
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

	hosts, err := s.store.ListProxyHosts(applyCtx)
	if err != nil {
		s.logger.Error("list proxy hosts for nginx apply", "error", err)
		return "Proxy host kaydedildi; ancak Nginx yapılandırması üretilemedi."
	}
	if err := s.nginx.Apply(applyCtx, hosts); err != nil {
		s.logger.Error("apply nginx configuration", "error", err)
		return "Kayıt tamamlandı; ancak Nginx yapılandırması uygulanamadı: " + err.Error()
	}
	return ""
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookieName)
		if err != nil || cookie.Value == "" {
			writeAPIError(w, http.StatusUnauthorized, "unauthorized", "Oturum açmanız gerekiyor.")
			return
		}

		user, err := s.store.UserBySessionHash(r.Context(), hashSessionToken(cookie.Value))
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				s.logger.Error("resolve session", "error", err)
				writeAPIError(w, http.StatusInternalServerError, "internal_error", "Oturum doğrulanamadı.")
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
			writeAPIError(w, http.StatusUnauthorized, "unauthorized", "Oturum açmanız gerekiyor.")
			return
		}
		if user.MustChangePassword {
			writeAPIError(w, http.StatusPreconditionRequired, "password_change_required", "Devam etmeden önce parolanızı değiştirmelisiniz.")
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
				writeAPIError(w, http.StatusForbidden, "invalid_origin", "İstek kaynağı doğrulanamadı.")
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

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		next.ServeHTTP(w, r)
		s.logger.Info("http request",
			"method", r.Method,
			"path", r.URL.Path,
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
				writeAPIError(w, http.StatusInternalServerError, "internal_error", "Beklenmeyen bir hata oluştu.")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) storeError(w http.ResponseWriter, operation string, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "not_found", "Kayıt bulunamadı.")
	case errors.Is(err, store.ErrConflict):
		writeAPIError(w, http.StatusConflict, "conflict", "Bu domain başka bir proxy host tarafından kullanılıyor.")
	default:
		s.internalError(w, operation, err)
	}
}

func (s *Server) internalError(w http.ResponseWriter, operation string, err error) {
	s.logger.Error(operation, "error", err)
	writeAPIError(w, http.StatusInternalServerError, "internal_error", "İşlem tamamlanamadı.")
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
		writeAPIError(w, http.StatusBadRequest, "invalid_id", "Geçersiz kayıt numarası.")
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
			return errors.New("JSON gövdesi boş olamaz")
		}
		return fmt.Errorf("geçersiz JSON: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("JSON gövdesinde yalnızca bir nesne bulunabilir")
	}
	return nil
}

func writeDecodeError(w http.ResponseWriter, err error) {
	var maxBytesError *http.MaxBytesError
	if errors.As(err, &maxBytesError) {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "request_too_large", "İstek gövdesi izin verilen boyutu aşıyor.")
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
