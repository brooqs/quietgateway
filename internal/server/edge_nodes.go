package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/nodehub"
	"github.com/brooqs/quietgateway/internal/store"
)

type edgeNodeRequest struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

func (s *Server) edgeNodesAvailable(w http.ResponseWriter) bool {
	if s.nodeHub != nil {
		return true
	}
	writeAPIError(w, http.StatusServiceUnavailable, "edge_node_unavailable", "Edge node management is not available on this instance.")
	return false
}

func (s *Server) writeEdgeNodeError(w http.ResponseWriter, operation string, err error) {
	if errors.Is(err, store.ErrNotFound) {
		writeAPIError(w, http.StatusNotFound, "not_found", "Edge node not found.")
		return
	}
	if nodehub.IsValidationError(err) {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	s.logger.Warn(operation, "error", err)
	writeAPIError(w, http.StatusBadGateway, "edge_node_error", err.Error())
}

func (s *Server) handleListEdgeNodes(w http.ResponseWriter, r *http.Request) {
	if !s.edgeNodesAvailable(w) {
		return
	}
	nodes, err := s.nodeHub.List(r.Context())
	if err != nil {
		s.writeEdgeNodeError(w, "list edge nodes", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
}

func (s *Server) handleCreateEdgeNode(w http.ResponseWriter, r *http.Request) {
	if !s.edgeNodesAvailable(w) {
		return
	}
	var request edgeNodeRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	created, token, err := s.nodeHub.Create(r.Context(), request.Name, request.URL)
	if err != nil {
		s.writeEdgeNodeError(w, "create edge node", err)
		return
	}
	publicKey, installCommand, err := s.nodeHub.ManagementSSHKey()
	if err != nil {
		s.writeEdgeNodeError(w, "edge ssh key", err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"node": created, "token": token, "sshPublicKey": publicKey, "sshInstallCommand": installCommand,
	})
}

func (s *Server) handleEdgeNodeSSHKey(w http.ResponseWriter, r *http.Request) {
	if !s.edgeNodesAvailable(w) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	_, publicKey, installCommand, err := s.nodeHub.SSHKeyInfo(r.Context(), id)
	if err != nil {
		s.writeEdgeNodeError(w, "get edge node ssh key", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"publicKey": publicKey, "installCommand": installCommand})
}

func (s *Server) handleManagementSSHKey(w http.ResponseWriter, r *http.Request) {
	if !s.edgeNodesAvailable(w) {
		return
	}
	publicKey, installCommand, err := s.nodeHub.ManagementSSHKey()
	if err != nil {
		s.writeEdgeNodeError(w, "get management ssh key", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"publicKey": publicKey, "installCommand": installCommand})
}

func (s *Server) handleRotateManagementSSHKey(w http.ResponseWriter, r *http.Request) {
	if !s.edgeNodesAvailable(w) {
		return
	}
	publicKey, installCommand, err := s.nodeHub.RotateManagementSSHKey()
	if err != nil {
		s.writeEdgeNodeError(w, "rotate management ssh key", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"publicKey": publicKey, "installCommand": installCommand})
}

func (s *Server) handleDeleteEdgeNode(w http.ResponseWriter, r *http.Request) {
	if !s.edgeNodesAvailable(w) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	hosts, err := s.store.ListProxyHosts(r.Context())
	if err != nil {
		s.internalError(w, "list proxy hosts for edge node delete", err)
		return
	}
	for _, host := range hosts {
		if host.NodeID == id {
			writeAPIError(w, http.StatusConflict, "edge_node_in_use", "The edge node is used by a proxy host; move or delete those hosts first.")
			return
		}
	}
	if err := s.nodeHub.Delete(r.Context(), id); err != nil {
		s.writeEdgeNodeError(w, "delete edge node", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleTestEdgeNode(w http.ResponseWriter, r *http.Request) {
	if !s.edgeNodesAvailable(w) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	node, err := s.nodeHub.Test(r.Context(), id)
	if err != nil {
		s.writeEdgeNodeError(w, "test edge node", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"node": node})
}

func (s *Server) handleSyncEdgeNode(w http.ResponseWriter, r *http.Request) {
	if !s.edgeNodesAvailable(w) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	node, err := s.nodeHub.Sync(r.Context(), id)
	if err != nil {
		s.writeEdgeNodeError(w, "sync edge node", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"node": node})
}

func (s *Server) handleDeployEdgeNode(w http.ResponseWriter, r *http.Request) {
	if !s.edgeNodesAvailable(w) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var request nodehub.DeployRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	node, err := s.nodeHub.Deploy(r.Context(), id, request)
	if err != nil {
		s.writeEdgeNodeError(w, "deploy edge node", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"node": node})
}

// localProxyHosts filters out hosts assigned to remote edge nodes.
func localProxyHosts(hosts []model.ProxyHost) []model.ProxyHost {
	local := make([]model.ProxyHost, 0, len(hosts))
	for _, host := range hosts {
		if host.NodeID == 0 {
			local = append(local, host)
		}
	}
	return local
}

func extractHostNodeIDs(hosts []model.ProxyHost, certificateID *int64, accessListID *int64) []int64 {
	seen := map[int64]bool{}
	var ids []int64
	for _, host := range hosts {
		if host.NodeID == 0 {
			continue
		}
		if certificateID != nil && (host.CertificateID == nil || *host.CertificateID != *certificateID) {
			continue
		}
		if accessListID != nil && (host.AccessListID == nil || *host.AccessListID != *accessListID) {
			continue
		}
		if !seen[host.NodeID] {
			seen[host.NodeID] = true
			ids = append(ids, host.NodeID)
		}
	}
	return ids
}

// syncEdgeNodes pushes the current configuration to the given nodes and
// returns a combined user-facing warning, if any.
func (s *Server) syncEdgeNodes(ctx context.Context, ids ...int64) string {
	if s.nodeHub == nil || len(ids) == 0 {
		return ""
	}
	seen := map[int64]bool{}
	var warnings []string
	for _, id := range ids {
		if id == 0 || seen[id] {
			continue
		}
		seen[id] = true
		syncCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
		_, err := s.nodeHub.Sync(syncCtx, id)
		cancel()
		if err != nil {
			s.logger.Warn("sync edge node", "id", id, "error", err)
			warnings = append(warnings, "edge node sync failed: "+err.Error())
		}
	}
	return strings.Join(warnings, "; ")
}

func (s *Server) syncEdgeNodesForCertificate(ctx context.Context, certificateID int64) {
	if s.nodeHub == nil {
		return
	}
	hosts, err := s.store.ListProxyHosts(ctx)
	if err != nil {
		return
	}
	s.syncEdgeNodes(ctx, extractHostNodeIDs(hosts, &certificateID, nil)...)
}

func (s *Server) syncEdgeNodesForAccessList(ctx context.Context, accessListID int64) {
	if s.nodeHub == nil {
		return
	}
	hosts, err := s.store.ListProxyHosts(ctx)
	if err != nil {
		return
	}
	s.syncEdgeNodes(ctx, extractHostNodeIDs(hosts, nil, &accessListID)...)
}
