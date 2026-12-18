package server

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"

	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/store"
	"github.com/brooqs/quietgateway/internal/wireguard"
	"github.com/skip2/go-qrcode"
)

// clientConfigQR renders a scannable QR code (PNG data URL) for a one-time
// client configuration. An empty result means QR generation failed; the
// text config remains fully usable.
func clientConfigQR(configText string) string {
	if strings.TrimSpace(configText) == "" {
		return ""
	}
	png, err := qrcode.Encode(configText, qrcode.Medium, 512)
	if err != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
}

type wireGuardConfigRequest struct {
	Enabled         *bool    `json:"enabled"`
	InterfaceName   string   `json:"interfaceName"`
	ListenPort      int      `json:"listenPort"`
	SubnetCIDR      string   `json:"subnetCidr"`
	MTU             int      `json:"mtu"`
	DNS             string   `json:"dns"`
	EndpointHost    string   `json:"endpointHost"`
	AllowedNetworks []string `json:"allowedNetworks"`
}

type wireGuardPeerRequest struct {
	Name    string `json:"name"`
	Note    string `json:"note"`
	Enabled *bool  `json:"enabled"`
}

func (s *Server) handleWireGuardGetConfig(w http.ResponseWriter, r *http.Request) {
	if !s.wireGuardAvailable(w) {
		return
	}
	cfg, err := s.wireGuard.Config(r.Context())
	if err != nil {
		s.internalError(w, "get wireguard config", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":            cfg,
		"platformSupported": s.wireGuard.Available() == nil,
	})
}

func (s *Server) handleWireGuardPutConfig(w http.ResponseWriter, r *http.Request) {
	if !s.wireGuardAvailable(w) {
		return
	}
	var request wireGuardConfigRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	existing, err := s.wireGuard.Config(r.Context())
	if err != nil {
		s.internalError(w, "get wireguard config", err)
		return
	}

	enabled := existing.Enabled
	if request.Enabled != nil {
		enabled = *request.Enabled
	}
	listenPort := coalesceInt(request.ListenPort, existing.ListenPort)
	if listenPort <= 0 {
		generated, err := wireguard.GenerateListenPort()
		if err != nil {
			s.internalError(w, "generate wireguard listen port", err)
			return
		}
		listenPort = generated
	}
	cfg := model.WireGuardConfig{
		Enabled:         enabled,
		InterfaceName:   coalesceString(request.InterfaceName, existing.InterfaceName),
		ListenPort:      listenPort,
		SubnetCIDR:      coalesceString(request.SubnetCIDR, existing.SubnetCIDR),
		MTU:             coalesceInt(request.MTU, existing.MTU),
		DNS:             coalesceString(request.DNS, existing.DNS),
		EndpointHost:    coalesceString(request.EndpointHost, existing.EndpointHost),
		AllowedNetworks: request.AllowedNetworks,
	}
	if request.AllowedNetworks == nil {
		cfg.AllowedNetworks = existing.AllowedNetworks
	}

	saved, err := s.wireGuard.SaveConfig(r.Context(), cfg)
	if err != nil {
		s.writeWireGuardError(w, "save wireguard config", err)
		return
	}
	if s.firewall != nil {
		if _, err := s.firewall.Refresh(r.Context()); err != nil {
			s.logger.Warn("refresh firewall after wireguard config change", "error", err)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": saved})
}

func (s *Server) handleWireGuardListPeers(w http.ResponseWriter, r *http.Request) {
	if !s.wireGuardAvailable(w) {
		return
	}
	peers, err := s.wireGuard.Peers(r.Context())
	if err != nil {
		s.internalError(w, "list wireguard peers", err)
		return
	}
	if peers == nil {
		peers = []model.WireGuardPeer{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"peers": peers})
}

func (s *Server) handleWireGuardCreatePeer(w http.ResponseWriter, r *http.Request) {
	if !s.wireGuardAvailable(w) {
		return
	}
	var request wireGuardPeerRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	peer, clientConfig, err := s.wireGuard.CreatePeer(r.Context(), request.Name, request.Note)
	if err != nil {
		s.writeWireGuardError(w, "create wireguard peer", err)
		return
	}
	response := map[string]any{
		"peer":         peer,
		"clientConfig": clientConfig,
	}
	if qr := clientConfigQR(clientConfig); qr != "" {
		response["clientConfigQr"] = qr
	}
	writeJSON(w, http.StatusCreated, response)
}

func (s *Server) handleWireGuardUpdatePeer(w http.ResponseWriter, r *http.Request) {
	if !s.wireGuardAvailable(w) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var request wireGuardPeerRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	enabled := true
	if request.Enabled != nil {
		enabled = *request.Enabled
	}
	peer, err := s.wireGuard.UpdatePeer(r.Context(), id, request.Name, request.Note, enabled)
	if err != nil {
		s.writeWireGuardError(w, "update wireguard peer", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"peer": peer})
}

func (s *Server) handleWireGuardDeletePeer(w http.ResponseWriter, r *http.Request) {
	if !s.wireGuardAvailable(w) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.wireGuard.DeletePeer(r.Context(), id); err != nil {
		s.writeWireGuardError(w, "delete wireguard peer", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleWireGuardRotatePeer(w http.ResponseWriter, r *http.Request) {
	if !s.wireGuardAvailable(w) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	peer, clientConfig, err := s.wireGuard.RotatePeer(r.Context(), id)
	if err != nil {
		s.writeWireGuardError(w, "rotate wireguard peer", err)
		return
	}
	response := map[string]any{
		"peer":         peer,
		"clientConfig": clientConfig,
	}
	if qr := clientConfigQR(clientConfig); qr != "" {
		response["clientConfigQr"] = qr
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) handleWireGuardStatus(w http.ResponseWriter, r *http.Request) {
	if !s.wireGuardAvailable(w) {
		return
	}
	status, err := s.wireGuard.Status(r.Context())
	if err != nil {
		s.internalError(w, "wireguard status", err)
		return
	}
	if status == nil {
		status = []wireguard.PeerStatus{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": status})
}

func (s *Server) wireGuardAvailable(w http.ResponseWriter) bool {
	if s.wireGuard != nil {
		return true
	}
	writeAPIError(w, http.StatusServiceUnavailable, "wireguard_unavailable", "WireGuard is not available on this platform or instance.")
	return false
}

func (s *Server) writeWireGuardError(w http.ResponseWriter, operation string, err error) {
	var validation *wireguard.ValidationError
	if errors.As(err, &validation) {
		writeAPIError(w, http.StatusUnprocessableEntity, "wireguard_validation", validation.Error())
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		writeAPIError(w, http.StatusNotFound, "not_found", "The wireguard peer was not found.")
		return
	}
	if errors.Is(err, store.ErrConflict) {
		writeAPIError(w, http.StatusConflict, "wireguard_conflict", "The wireguard peer conflicts with an existing peer.")
		return
	}
	s.internalError(w, operation, err)
}

func coalesceString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func coalesceInt(value, fallback int) int {
	if value == 0 {
		return fallback
	}
	return value
}
