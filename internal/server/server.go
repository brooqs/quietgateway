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
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/brooqs/npm-go/internal/model"
	"github.com/brooqs/npm-go/internal/nginx"
	"github.com/brooqs/npm-go/internal/proxyhost"
	"github.com/brooqs/npm-go/internal/store"
	"github.com/brooqs/npm-go/internal/ui"
	"golang.org/x/crypto/bcrypt"
)

const (
	sessionCookieName = "npm_go_session"
	maxRequestBody    = 1 << 20
)

// Options configures the HTTP server.
type Options struct {
	Store        store.Store
	Nginx        *nginx.Manager
	Logger       *slog.Logger
	SessionTTL   time.Duration
	SecureCookie bool
}

// Server exposes the embedded API and web UI.
type Server struct {
	store        store.Store
	nginx        *nginx.Manager
	logger       *slog.Logger
	sessionTTL   time.Duration
	secureCookie bool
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
	return &Server{
		store:        options.Store,
		nginx:        options.Nginx,
		logger:       logger,
		sessionTTL:   sessionTTL,
		secureCookie: options.SecureCookie,
	}
}

// Handler returns the complete HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("POST /api/auth/login", s.withStateChange(s.handleLogin))
	mux.HandleFunc("POST /api/auth/logout", s.withStateChange(s.handleLogout))
	mux.HandleFunc("GET /api/auth/me", s.requireAuth(s.handleCurrentUser))

	mux.HandleFunc("GET /api/proxy-hosts", s.requireAuth(s.handleListProxyHosts))
	mux.HandleFunc("POST /api/proxy-hosts", s.requireAuth(s.withStateChange(s.handleCreateProxyHost)))
	mux.HandleFunc("GET /api/proxy-hosts/{id}", s.requireAuth(s.handleGetProxyHost))
	mux.HandleFunc("PUT /api/proxy-hosts/{id}", s.requireAuth(s.withStateChange(s.handleUpdateProxyHost)))
	mux.HandleFunc("DELETE /api/proxy-hosts/{id}", s.requireAuth(s.withStateChange(s.handleDeleteProxyHost)))

	mux.HandleFunc("GET /api/nginx/status", s.requireAuth(s.handleNginxStatus))
	mux.HandleFunc("POST /api/nginx/reload", s.requireAuth(s.withStateChange(s.handleNginxReload)))

	embeddedUI := ui.Handler()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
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
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	request.Email = strings.ToLower(strings.TrimSpace(request.Email))
	if request.Email == "" || request.Password == "" {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "E-posta ve parola zorunludur.")
		return
	}

	user, err := s.store.UserByEmail(r.Context(), request.Email)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(request.Password)) != nil {
		// Do not reveal whether the email exists.
		writeAPIError(w, http.StatusUnauthorized, "invalid_credentials", "E-posta veya parola hatalı.")
		return
	}

	token, err := newSessionToken()
	if err != nil {
		s.logger.Error("create session token", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "Oturum oluşturulamadı.")
		return
	}
	expiresAt := time.Now().Add(s.sessionTTL)
	if err := s.store.CreateSession(r.Context(), hashSessionToken(token), user.ID, expiresAt); err != nil {
		s.logger.Error("store session", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "Oturum kaydedilemedi.")
		return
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
	Name             string   `json:"name"`
	DomainNames      []string `json:"domainNames"`
	ForwardScheme    string   `json:"forwardScheme"`
	ForwardHost      string   `json:"forwardHost"`
	ForwardPort      int      `json:"forwardPort"`
	WebSocketEnabled bool     `json:"websocketEnabled"`
	Enabled          *bool    `json:"enabled"`
}

func (s *Server) handleCreateProxyHost(w http.ResponseWriter, r *http.Request) {
	var request proxyHostRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	enabled := true
	if request.Enabled != nil {
		enabled = *request.Enabled
	}
	host := model.ProxyHost{
		Name:             request.Name,
		DomainNames:      request.DomainNames,
		ForwardScheme:    request.ForwardScheme,
		ForwardHost:      request.ForwardHost,
		ForwardPort:      request.ForwardPort,
		WebSocketEnabled: request.WebSocketEnabled,
		Enabled:          enabled,
	}
	if err := proxyhost.Validate(&host); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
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
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	existing, err := s.store.ProxyHostByID(r.Context(), id)
	if err != nil {
		s.storeError(w, "get proxy host", err)
		return
	}
	enabled := existing.Enabled
	if request.Enabled != nil {
		enabled = *request.Enabled
	}
	host := model.ProxyHost{
		ID:               id,
		Name:             request.Name,
		DomainNames:      request.DomainNames,
		ForwardScheme:    request.ForwardScheme,
		ForwardHost:      request.ForwardHost,
		ForwardPort:      request.ForwardPort,
		WebSocketEnabled: request.WebSocketEnabled,
		Enabled:          enabled,
	}
	if err := proxyhost.Validate(&host); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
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
	if err := s.store.DeleteProxyHost(r.Context(), id); err != nil {
		s.storeError(w, "delete proxy host", err)
		return
	}
	warning := s.applyNginx(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "warning": warning})
}

func (s *Server) handleNginxStatus(w http.ResponseWriter, r *http.Request) {
	if s.nginx == nil {
		writeJSON(w, http.StatusOK, map[string]any{"status": nginx.Status{Managed: false}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": s.nginx.Status()})
}

func (s *Server) handleNginxReload(w http.ResponseWriter, r *http.Request) {
	if s.nginx == nil {
		writeAPIError(w, http.StatusBadRequest, "nginx_disabled", "Nginx yönetimi kapalı.")
		return
	}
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

func (s *Server) applyNginx(ctx context.Context) string {
	if s.nginx == nil {
		return ""
	}
	hosts, err := s.store.ListProxyHosts(ctx)
	if err != nil {
		s.logger.Error("list proxy hosts for nginx apply", "error", err)
		return "Proxy host kaydedildi; ancak Nginx yapılandırması üretilemedi."
	}
	if err := s.nginx.Apply(ctx, hosts); err != nil {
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
			}
			s.clearSessionCookie(w)
			writeAPIError(w, http.StatusUnauthorized, "unauthorized", "Oturumunuz sona erdi.")
			return
		}

		ctx := context.WithValue(r.Context(), userContextKey{}, user)
		next(w, r.WithContext(ctx))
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

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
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
