package server

import (
	"errors"
	"net/http"

	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/wan"
)

type wanConfigRequest struct {
	Enabled           *bool  `json:"enabled"`
	EthernetInterface string `json:"ethernetInterface"`
	PPPInterface      string `json:"pppInterface"`
	Username          string `json:"username"`
	Password          string `json:"password"`
	MTU               int    `json:"mtu"`
	DefaultRoute      *bool  `json:"defaultRoute"`
	ServiceName       string `json:"serviceName"`
}

func (s *Server) handleWANGetConfig(w http.ResponseWriter, r *http.Request) {
	if !s.wanAvailable(w) {
		return
	}
	cfg, err := s.wan.Config(r.Context())
	if err != nil {
		s.internalError(w, "get wan config", err)
		return
	}
	status, err := s.wan.Status(r.Context())
	if err != nil {
		s.internalError(w, "get wan status", err)
		return
	}
	interfaces, err := s.wan.Interfaces()
	if err != nil {
		s.logger.Warn("list wan interfaces", "error", err)
		interfaces = []wan.InterfaceInfo{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": cfg, "status": status, "interfaces": interfaces})
}

func (s *Server) handleWANPutConfig(w http.ResponseWriter, r *http.Request) {
	if !s.wanAvailable(w) {
		return
	}
	var request wanConfigRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	existing, err := s.wan.Config(r.Context())
	if err != nil {
		s.internalError(w, "get wan config", err)
		return
	}
	enabled := existing.Enabled
	if request.Enabled != nil {
		enabled = *request.Enabled
	}
	defaultRoute := existing.DefaultRoute
	if request.DefaultRoute != nil {
		defaultRoute = *request.DefaultRoute
	}
	cfg := model.WANConfig{
		Enabled:           enabled,
		EthernetInterface: request.EthernetInterface,
		PPPInterface:      request.PPPInterface,
		Username:          request.Username,
		MTU:               request.MTU,
		DefaultRoute:      defaultRoute,
		ServiceName:       request.ServiceName,
	}
	if cfg.PPPInterface == "" {
		cfg.PPPInterface = existing.PPPInterface
	}
	if cfg.MTU == 0 {
		cfg.MTU = existing.MTU
	}
	saved, status, err := s.wan.SaveConfig(r.Context(), cfg, request.Password)
	if err != nil {
		s.writeWANError(w, "save wan config", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": saved, "status": status})
}

func (s *Server) handleWANUp(w http.ResponseWriter, r *http.Request) {
	if !s.wanAvailable(w) {
		return
	}
	status, err := s.wan.Up(r.Context())
	if err != nil {
		s.writeWANError(w, "connect wan", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": status})
}

func (s *Server) handleWANDown(w http.ResponseWriter, r *http.Request) {
	if !s.wanAvailable(w) {
		return
	}
	status, err := s.wan.Down(r.Context())
	if err != nil {
		s.writeWANError(w, "disconnect wan", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": status})
}

func (s *Server) handleWANStatus(w http.ResponseWriter, r *http.Request) {
	if !s.wanAvailable(w) {
		return
	}
	status, err := s.wan.Status(r.Context())
	if err != nil {
		s.internalError(w, "get wan status", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": status})
}

func (s *Server) wanAvailable(w http.ResponseWriter) bool {
	if s.wan != nil {
		return true
	}
	writeAPIError(w, http.StatusServiceUnavailable, "wan_unavailable", "WAN management is not available on this platform or instance.")
	return false
}

func (s *Server) writeWANError(w http.ResponseWriter, operation string, err error) {
	if errors.Is(err, wan.ErrUnavailable) {
		writeAPIError(w, http.StatusServiceUnavailable, "wan_unavailable", "PPPoE WAN management requires Linux with ppp installed.")
		return
	}
	// Validation and pppd failures are caller-facing.
	writeAPIError(w, http.StatusUnprocessableEntity, "wan_validation", err.Error())
}
