package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/brooqs/quietgateway/internal/firewall"
)

type firewallModeRequest struct {
	Mode string `json:"mode"`
}

type firewallAllowancesRequest struct {
	AllowedNetworks   []string `json:"allowedNetworks"`
	AllowedInterfaces []string `json:"allowedInterfaces"`
	NATInterface      string   `json:"natInterface"`
}

func (s *Server) handleFirewallGetStatus(w http.ResponseWriter, r *http.Request) {
	if !s.firewallAvailable(w) {
		return
	}
	status, err := s.firewall.Status(r.Context())
	if err != nil {
		s.internalError(w, "get firewall status", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": status})
}

func (s *Server) handleFirewallSetMode(w http.ResponseWriter, r *http.Request) {
	if !s.firewallAvailable(w) {
		return
	}
	var request firewallModeRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	mode := firewall.Mode(strings.ToLower(strings.TrimSpace(request.Mode)))
	if !firewall.ValidMode(string(mode)) {
		writeAPIError(w, http.StatusUnprocessableEntity, "firewall_validation", "Mode must be one of: "+firewall.ModeList()+".")
		return
	}
	status, err := s.firewall.SetMode(r.Context(), mode)
	if err != nil {
		s.writeFirewallError(w, "set firewall mode", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": status,
		"notice": secureTransitionNotice(status),
	})
}

func (s *Server) handleFirewallConfirmSecure(w http.ResponseWriter, r *http.Request) {
	if !s.firewallAvailable(w) {
		return
	}
	status, err := s.firewall.ConfirmSecure(r.Context())
	if err != nil {
		s.writeFirewallError(w, "confirm secure firewall", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": status})
}

func (s *Server) handleFirewallCloseSSH(w http.ResponseWriter, r *http.Request) {
	if !s.firewallAvailable(w) {
		return
	}
	if err := s.firewall.CloseSSH(r.Context()); err != nil {
		s.writeFirewallError(w, "close ssh", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"closed": true})
}

func (s *Server) handleFirewallSetAllowances(w http.ResponseWriter, r *http.Request) {
	if !s.firewallAvailable(w) {
		return
	}
	var request firewallAllowancesRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	sources := normalizeStringSlice(request.AllowedNetworks)
	interfaces := normalizeStringSlice(request.AllowedInterfaces)
	natInterface := strings.TrimSpace(request.NATInterface)

	status, err := s.firewall.SetAllowances(r.Context(), sources, interfaces, natInterface)
	if err != nil {
		s.writeFirewallError(w, "set firewall allowances", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": status})
}

func normalizeStringSlice(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func (s *Server) firewallAvailable(w http.ResponseWriter) bool {
	if s.firewall != nil {
		return true
	}
	writeAPIError(w, http.StatusServiceUnavailable, "firewall_unavailable", "Firewall management is not available on this platform or instance.")
	return false
}

func (s *Server) writeFirewallError(w http.ResponseWriter, operation string, err error) {
	if errors.Is(err, firewall.ErrUnavailable) {
		writeAPIError(w, http.StatusServiceUnavailable, "firewall_unavailable", "nftables is not available on this host.")
		return
	}
	s.internalError(w, operation, err)
}

// secureTransitionNotice explains the rollback window to the operator.
func secureTransitionNotice(status firewall.Status) string {
	if !status.SecurePending || status.PendingDeadline == nil {
		return ""
	}
	return "Secure mode is active pending confirmation; if not confirmed from this panel before the deadline, the firewall rolls back to local mode automatically."
}
