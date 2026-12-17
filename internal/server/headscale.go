package server

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/brooqs/quietgateway/internal/headscale"
)

type headscaleConfigRequest struct {
	APIURL      string `json:"apiUrl"`
	LoginServer string `json:"loginServer"`
	APIKey      string `json:"apiKey"`
	ClearAPIKey bool   `json:"clearApiKey"`
}

type headscaleRenameRequest struct {
	Name string `json:"name"`
}

type headscaleRoutesRequest struct {
	Routes []string `json:"routes"`
}

type headscaleRegisterRequest struct {
	User       string `json:"user"`
	Reusable   bool   `json:"reusable"`
	Ephemeral  bool   `json:"ephemeral"`
	Expiration string `json:"expiration"`
}

func (s *Server) headscaleAvailable(w http.ResponseWriter) bool {
	if s.headscale != nil {
		return true
	}
	writeAPIError(w, http.StatusServiceUnavailable, "headscale_unavailable", "Headscale management is not available on this instance.")
	return false
}

func (s *Server) writeHeadscaleError(w http.ResponseWriter, operation string, err error) {
	if errors.Is(err, headscale.ErrNotConfigured) {
		writeAPIError(w, http.StatusServiceUnavailable, "headscale_not_configured", "Headscale is not configured yet.")
		return
	}
	if headscale.IsValidationError(err) {
		writeAPIError(w, http.StatusUnprocessableEntity, "headscale_validation", err.Error())
		return
	}
	var upstream *headscale.UpstreamError
	if errors.As(err, &upstream) {
		status := http.StatusBadGateway
		code := "headscale_upstream"
		switch upstream.Status {
		case http.StatusBadRequest, http.StatusUnprocessableEntity:
			status = http.StatusUnprocessableEntity
			code = "headscale_validation"
		case http.StatusNotFound:
			status = http.StatusNotFound
			code = "headscale_not_found"
		case http.StatusConflict:
			status = http.StatusConflict
			code = "headscale_conflict"
		}
		writeAPIError(w, status, code, err.Error())
		return
	}
	// Connection test failures in UpdateConfig wrap a transport error.
	if strings.Contains(err.Error(), "connection test failed") {
		writeAPIError(w, http.StatusUnprocessableEntity, "headscale_validation", err.Error())
		return
	}
	s.internalError(w, operation, err)
}

func (s *Server) handleHeadscaleStatus(w http.ResponseWriter, r *http.Request) {
	if !s.headscaleAvailable(w) {
		return
	}
	status, err := s.headscale.Status(r.Context())
	if err != nil {
		s.writeHeadscaleError(w, "headscale status", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": status})
}

func (s *Server) handleHeadscaleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	if !s.headscaleAvailable(w) {
		return
	}
	var request headscaleConfigRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	status, err := s.headscale.UpdateConfig(r.Context(), request.APIURL, request.LoginServer, request.APIKey, request.ClearAPIKey)
	if err != nil {
		s.writeHeadscaleError(w, "update headscale config", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": status})
}

func (s *Server) handleHeadscaleOverview(w http.ResponseWriter, r *http.Request) {
	if !s.headscaleAvailable(w) {
		return
	}
	overview, err := s.headscale.Overview(r.Context())
	if err != nil {
		s.writeHeadscaleError(w, "headscale overview", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"overview": overview})
}

func (s *Server) handleHeadscaleListNodes(w http.ResponseWriter, r *http.Request) {
	if !s.headscaleAvailable(w) {
		return
	}
	nodes, err := s.headscale.Nodes(r.Context())
	if err != nil {
		s.writeHeadscaleError(w, "list headscale nodes", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
}

func (s *Server) handleHeadscaleGetNode(w http.ResponseWriter, r *http.Request) {
	if !s.headscaleAvailable(w) {
		return
	}
	node, err := s.headscale.Node(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeHeadscaleError(w, "get headscale node", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"node": node})
}

func (s *Server) handleHeadscaleRenameNode(w http.ResponseWriter, r *http.Request) {
	if !s.headscaleAvailable(w) {
		return
	}
	var request headscaleRenameRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	node, err := s.headscale.RenameNode(r.Context(), r.PathValue("id"), request.Name)
	if err != nil {
		s.writeHeadscaleError(w, "rename headscale node", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"node": node})
}

func (s *Server) handleHeadscaleDeleteNode(w http.ResponseWriter, r *http.Request) {
	if !s.headscaleAvailable(w) {
		return
	}
	if err := s.headscale.DeleteNode(r.Context(), r.PathValue("id")); err != nil {
		s.writeHeadscaleError(w, "delete headscale node", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleHeadscaleApproveRoutes(w http.ResponseWriter, r *http.Request) {
	if !s.headscaleAvailable(w) {
		return
	}
	var request headscaleRoutesRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	node, err := s.headscale.ApproveRoutes(r.Context(), r.PathValue("id"), request.Routes)
	if err != nil {
		s.writeHeadscaleError(w, "approve headscale routes", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"node": node})
}

func (s *Server) handleHeadscaleListUsers(w http.ResponseWriter, r *http.Request) {
	if !s.headscaleAvailable(w) {
		return
	}
	users, err := s.headscale.Users(r.Context())
	if err != nil {
		s.writeHeadscaleError(w, "list headscale users", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleHeadscaleCreateUser(w http.ResponseWriter, r *http.Request) {
	if !s.headscaleAvailable(w) {
		return
	}
	var request headscaleRenameRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	user, err := s.headscale.CreateUser(r.Context(), request.Name)
	if err != nil {
		s.writeHeadscaleError(w, "create headscale user", err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"user": user})
}

func (s *Server) handleHeadscaleRenameUser(w http.ResponseWriter, r *http.Request) {
	if !s.headscaleAvailable(w) {
		return
	}
	var request headscaleRenameRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	if err := s.headscale.RenameUser(r.Context(), r.PathValue("name"), request.Name); err != nil {
		s.writeHeadscaleError(w, "rename headscale user", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"renamed": true})
}

func (s *Server) handleHeadscaleDeleteUser(w http.ResponseWriter, r *http.Request) {
	if !s.headscaleAvailable(w) {
		return
	}
	if err := s.headscale.DeleteUser(r.Context(), r.PathValue("name")); err != nil {
		s.writeHeadscaleError(w, "delete headscale user", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleHeadscaleRegisterNode(w http.ResponseWriter, r *http.Request) {
	if !s.headscaleAvailable(w) {
		return
	}
	var request headscaleRegisterRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	lifetime, err := parseHeadscaleLifetime(request.Expiration)
	if err != nil {
		s.writeHeadscaleError(w, "register headscale node", err)
		return
	}
	result, err := s.headscale.RegisterNode(r.Context(), request.User, request.Reusable, request.Ephemeral, lifetime)
	if err != nil {
		s.writeHeadscaleError(w, "register headscale node", err)
		return
	}
	writeJSON(w, http.StatusCreated, result)
}

func parseHeadscaleLifetime(value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 24 * time.Hour, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil {
		return 0, &headscale.ValidationError{Message: "expiration must be a duration such as 1h, 24h, 168h or 720h"}
	}
	if duration < time.Hour || duration > 365*24*time.Hour {
		return 0, &headscale.ValidationError{Message: "expiration must be between 1h and 8760h"}
	}
	return duration, nil
}

func (s *Server) handleHeadscaleListPreAuthKeys(w http.ResponseWriter, r *http.Request) {
	if !s.headscaleAvailable(w) {
		return
	}
	user := strings.TrimSpace(r.URL.Query().Get("user"))
	if user == "" {
		s.writeHeadscaleError(w, "list headscale preauth keys", &headscale.ValidationError{Message: "user query parameter is required"})
		return
	}
	keys, err := s.headscale.PreAuthKeys(r.Context(), user)
	if err != nil {
		s.writeHeadscaleError(w, "list headscale preauth keys", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

func (s *Server) handleHeadscaleExpirePreAuthKey(w http.ResponseWriter, r *http.Request) {
	if !s.headscaleAvailable(w) {
		return
	}
	if err := s.headscale.ExpirePreAuthKey(r.Context(), r.PathValue("id")); err != nil {
		s.writeHeadscaleError(w, "expire headscale preauth key", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"expired": true})
}
