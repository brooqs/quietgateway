package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/brooqs/quietgateway/internal/headscale"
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

type edgeProvisionRequest struct {
	Name                string `json:"name"`
	Host                string `json:"host"`
	Port                int    `json:"port"`
	User                string `json:"user"`
	Password            string `json:"password"`
	HostKeyFingerprint  string `json:"hostKeyFingerprint"`
	AcceptNewHostKey    bool   `json:"acceptNewHostKey"`
	HeadscaleUser       string `json:"headscaleUser"`
	HeadscaleExpiration string `json:"headscaleExpiration"`
}

func (s *Server) handlePreflightEdgeNode(w http.ResponseWriter, r *http.Request) {
	if !s.edgeNodesAvailable(w) {
		return
	}
	var request nodehub.DeployRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	result, err := s.nodeHub.Preflight(r.Context(), request)
	if err != nil {
		s.writeEdgeNodeError(w, "preflight edge node", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"preflight": result})
}

func (s *Server) handleProvisionEdgeNode(w http.ResponseWriter, r *http.Request) {
	if !s.edgeNodesAvailable(w) {
		return
	}
	var request edgeProvisionRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	if s.headscale == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "headscale_unavailable", "Headscale management is not available; automatic tailnet enrollment requires Headscale.")
		return
	}
	headscaleConfig, err := s.headscale.Config(r.Context())
	if err != nil {
		s.internalError(w, "read headscale config", err)
		return
	}
	if !headscaleConfig.APIKeyConfigured || headscaleConfig.LoginServer == "" {
		writeAPIError(w, http.StatusUnprocessableEntity, "headscale_not_configured", "Configure and connect Headscale before provisioning an edge node.")
		return
	}
	lifetime, err := parseHeadscaleLifetime(request.HeadscaleExpiration)
	if err != nil {
		s.writeHeadscaleError(w, "provision edge node", err)
		return
	}
	headscaleUser := strings.TrimSpace(request.HeadscaleUser)
	if headscaleUser == "" {
		headscaleUser = "default"
	}
	// Validate SSH reachability before creating a node record or a Headscale
	// preauth key, so unknown host keys / wrong credentials fail early.
	preflightReq := nodehub.DeployRequest{
		Host: request.Host, Port: request.Port, User: request.User,
		Password: request.Password, HostKeyFingerprint: request.HostKeyFingerprint,
		AcceptNewHostKey: request.AcceptNewHostKey,
	}
	preflight, err := s.nodeHub.Preflight(r.Context(), preflightReq)
	if err != nil {
		s.writeEdgeNodeError(w, "preflight edge node", err)
		return
	}
	if !preflight.ArchMatch {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", "remote architecture does not match the hub binary; provision a matching VPS")
		return
	}
	labRoutes := []string{}
	if s.mesh != nil {
		if local := s.mesh.Status(r.Context()); local.Connected {
			labRoutes = append(labRoutes, local.AdvertisedRoutes...)
		}
	}
	if err := s.ensureEdgeNodeACL(r.Context(), headscaleUser, labRoutes); err != nil {
		s.writeHeadscaleError(w, "ensure edge node ACL", err)
		return
	}
	registered, err := s.headscale.RegisterNode(r.Context(), headscaleUser, false, false, lifetime, nil)
	if err != nil {
		s.writeHeadscaleError(w, "register edge node in headscale", err)
		return
	}
	placeholderURL := "http://" + net.JoinHostPort(strings.TrimSpace(request.Host), "8444")
	if strings.TrimSpace(request.Host) == "" || strings.ContainsAny(request.Host, " \t\r\n/") {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", "SSH host is required")
		return
	}
	created, token, err := s.nodeHub.Create(r.Context(), request.Name, placeholderURL)
	if err != nil {
		s.writeEdgeNodeError(w, "create edge node", err)
		return
	}
	provisionReq := preflightReq
	provisionReq.PreAuthKey = registered.Key
	provisionReq.LoginServer = headscaleConfig.LoginServer
	provisionReq.TailscaleHostname = request.Name
	provisioned, err := s.nodeHub.Deploy(r.Context(), created.ID, provisionReq)
	if err != nil {
		// Keep the hub clean if deployment did not complete; partial remote
		// state (e.g. a tailnet node) can be deleted from Headscale.
		_ = s.nodeHub.Delete(context.Background(), created.ID)
		s.writeEdgeNodeError(w, "provision edge node", err)
		return
	}
	publicKey, installCommand, err := s.nodeHub.ManagementSSHKey()
	if err != nil {
		s.writeEdgeNodeError(w, "edge ssh key", err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"node": provisioned, "token": token,
		"sshPublicKey": publicKey, "sshInstallCommand": installCommand,
	})
}

// ensureEdgeNodeACL makes sure a provisioned edge node (owned by the given
// Headscale user) is reachable from the hub tailnet group and can reach the
// advertised lab subnets. It maintains group:edge plus two accept rules and
// is idempotent.
func (s *Server) ensureEdgeNodeACL(ctx context.Context, headscaleUser string, labRoutes []string) error {
	member := strings.TrimSuffix(strings.TrimSpace(headscaleUser), "@") + "@"
	policy, err := s.headscale.Policy(ctx)
	if err != nil {
		return err
	}
	edgeMembers := []string{}
	foundGroup := false
	for _, group := range policy.Groups {
		if group.Name == "group:edge" {
			foundGroup = true
			edgeMembers = append(edgeMembers, group.Members...)
		}
	}
	hasMember := false
	for _, existing := range edgeMembers {
		if existing == member {
			hasMember = true
		}
	}
	if !foundGroup {
		if _, err := s.headscale.MutatePolicyGroup(ctx, headscale.PolicyEntryRequest{
			Op: "create", Name: "group:edge", Members: []string{member},
		}); err != nil {
			return err
		}
	} else if !hasMember {
		edgeMembers = append(edgeMembers, member)
		if _, err := s.headscale.MutatePolicyGroup(ctx, headscale.PolicyEntryRequest{
			Op: "edit", Name: "group:edge", Members: edgeMembers,
		}); err != nil {
			return err
		}
	}
	policy, err = s.headscale.Policy(ctx)
	if err != nil {
		return err
	}
	hasRule := func(src string, dsts []string) bool {
		for _, rule := range policy.Rules {
			if !strings.EqualFold(rule.Action, "accept") {
				continue
			}
			srcMatch := false
			for _, existing := range rule.Src {
				if existing == src || existing == "*" {
					srcMatch = true
					break
				}
			}
			if !srcMatch {
				continue
			}
			covered := true
			for _, want := range dsts {
				found := false
				for _, existing := range rule.Dst {
					if existing == want || existing == "*:*" || existing == "*" {
						found = true
						break
					}
				}
				if !found {
					covered = false
					break
				}
			}
			if covered {
				return true
			}
		}
		return false
	}
	addRule := func(src string, dsts ...string) error {
		if hasRule(src, dsts) {
			return nil
		}
		if _, err := s.headscale.MutatePolicyRule(ctx, headscale.PolicyRuleRequest{
			Op: "create", Action: "accept", Src: []string{src}, Dst: dsts,
		}); err != nil {
			return err
		}
		policy, err = s.headscale.Policy(ctx)
		return err
	}
	// Hub (personal group) must reach the edge node agent API; admin already
	// has *:* in the default policy.
	if err := addRule("group:personal", "group:edge:*"); err != nil {
		return err
	}
	// Edge nodes use the tailnet DNS resolvers (the gateway and headscale
	// host run Pi-hole / DNS on tailnet IPs); allow port 53 only.
	if err := addRule("group:edge", "100.64.0.4:53", "100.64.0.6:53"); err != nil {
		return err
	}
	for _, route := range labRoutes {
		route = strings.TrimSpace(route)
		if route == "" {
			continue
		}
		if err := addRule("group:edge", route+":*"); err != nil {
			return err
		}
	}
	return nil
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
