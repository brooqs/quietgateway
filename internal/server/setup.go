package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/brooqs/quietgateway/internal/certificate"
	"github.com/brooqs/quietgateway/internal/firewall"
	"github.com/brooqs/quietgateway/internal/hostinfo"
	"github.com/brooqs/quietgateway/internal/mesh"
	"github.com/brooqs/quietgateway/internal/settings"
	"github.com/brooqs/quietgateway/internal/store"
)

const setupStateSetting = "setup_wizard"

type setupState struct {
	Profile     string    `json:"profile,omitempty"`
	AdminAccess string    `json:"adminAccess,omitempty"`
	MeshPlan    string    `json:"meshPlan,omitempty"`
	Completed   bool      `json:"completed"`
	Skipped     bool      `json:"skipped"`
	UpdatedAt   time.Time `json:"updatedAt,omitempty"`
}

type setupWarning struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Detail   string `json:"detail,omitempty"`
}

type setupInterfaceInfo struct {
	Name      string   `json:"name"`
	Up        bool     `json:"up"`
	Addresses []string `json:"addresses"`
	Prefixes  []string `json:"prefixes,omitempty"`
}

type setupPanelInfo struct {
	ListenAddr     string `json:"listenAddr,omitempty"`
	LoopbackOnly   bool   `json:"loopbackOnly"`
	SecureCookie   bool   `json:"secureCookie"`
	TrustedProxies int    `json:"trustedProxies"`
}

type setupNginxInfo struct {
	Managed         bool   `json:"managed"`
	BinaryAvailable bool   `json:"binaryAvailable"`
	Config          string `json:"config,omitempty"`
	IncludeVerified bool   `json:"includeVerified"`
	Ready           bool   `json:"ready"`
	LastError       string `json:"lastError,omitempty"`
}

type setupFirewallInfo struct {
	Supported         bool     `json:"supported"`
	Mode              string   `json:"mode,omitempty"`
	SecurePending     bool     `json:"securePending"`
	AllowedNetworks   []string `json:"allowedNetworks"`
	AllowedInterfaces []string `json:"allowedInterfaces"`
	NATInterface      string   `json:"natInterface,omitempty"`
	WireGuardEnabled  bool     `json:"wireguardEnabled"`
	TailscaleTrusted  bool     `json:"tailscaleTrusted"`
}

type setupTailscaleInfo struct {
	Installed        bool     `json:"installed"`
	Connected        bool     `json:"connected"`
	Hostname         string   `json:"hostname,omitempty"`
	IPs              []string `json:"ips"`
	AdvertisedRoutes []string `json:"advertisedRoutes"`
	LoginServer      string   `json:"loginServer,omitempty"`
}

type setupHeadscaleInfo struct {
	Configured  bool   `json:"configured"`
	Connected   bool   `json:"connected"`
	APIURL      string `json:"apiUrl,omitempty"`
	LoginServer string `json:"loginServer,omitempty"`
	Version     string `json:"version,omitempty"`
	Error       string `json:"error,omitempty"`
}

type setupWireGuardInfo struct {
	Supported     bool   `json:"supported"`
	Enabled       bool   `json:"enabled"`
	InterfaceName string `json:"interfaceName,omitempty"`
	ListenPort    int    `json:"listenPort,omitempty"`
}

type setupWANInfo struct {
	Supported bool   `json:"supported"`
	Enabled   bool   `json:"enabled"`
	Interface string `json:"interface,omitempty"`
	Connected bool   `json:"connected"`
	Address   string `json:"address,omitempty"`
	Platform  bool   `json:"platformSupported"`
}

type setupSuggested struct {
	Profile           string   `json:"profile"`
	AdminAccess       string   `json:"adminAccess"`
	MeshPlan          string   `json:"meshPlan"`
	FirewallMode      string   `json:"firewallMode"`
	AllowedNetworks   []string `json:"allowedNetworks"`
	AllowedInterfaces []string `json:"allowedInterfaces"`
	NATInterface      string   `json:"natInterface,omitempty"`
}

type setupPreflightResponse struct {
	Hostname          string               `json:"hostname"`
	OS                string               `json:"os"`
	Kernel            string               `json:"kernel"`
	Arch              string               `json:"arch"`
	Interfaces        []setupInterfaceInfo `json:"interfaces"`
	DefaultInterface  string               `json:"defaultInterface,omitempty"`
	DefaultInterfaces []string             `json:"defaultInterfaces,omitempty"`
	WANAddress        string               `json:"wanAddress,omitempty"`
	NetworkClass      string               `json:"networkClass"`
	Panel             setupPanelInfo       `json:"panel"`
	Nginx             setupNginxInfo       `json:"nginx"`
	Firewall          setupFirewallInfo    `json:"firewall"`
	Tailscale         setupTailscaleInfo   `json:"tailscale"`
	Headscale         setupHeadscaleInfo   `json:"headscale"`
	WireGuard         setupWireGuardInfo   `json:"wireguard"`
	WAN               setupWANInfo         `json:"wan"`
	Suggested         setupSuggested       `json:"suggested"`
	Warnings          []setupWarning       `json:"warnings"`
}

type setupRequest struct {
	Profile              string   `json:"profile"`
	AdminAccess          string   `json:"adminAccess"`
	MeshPlan             string   `json:"meshPlan"`
	Domain               string   `json:"domain,omitempty"`
	ACMEEmail            string   `json:"acmeEmail,omitempty"`
	CloudflareAPIToken   string   `json:"cloudflareApiToken,omitempty"`
	LabSubnet            string   `json:"labSubnet,omitempty"`
	FirewallMode         string   `json:"firewallMode,omitempty"`
	AllowedNetworks      []string `json:"allowedNetworks,omitempty"`
	AllowedInterfaces    []string `json:"allowedInterfaces,omitempty"`
	NATInterface         string   `json:"natInterface,omitempty"`
	HeadscaleAPIURL      string   `json:"headscaleApiUrl,omitempty"`
	HeadscaleLoginServer string   `json:"headscaleLoginServer,omitempty"`
	HeadscaleAPIKey      string   `json:"headscaleApiKey,omitempty"`
}

type setupAction struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type setupPlanResponse struct {
	Profile      string         `json:"profile"`
	AdminAccess  string         `json:"adminAccess"`
	MeshPlan     string         `json:"meshPlan"`
	FirewallMode string         `json:"firewallMode,omitempty"`
	Actions      []setupAction  `json:"actions"`
	Warnings     []setupWarning `json:"warnings"`
}

type setupApplyResult struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type setupApplyResponse struct {
	State           setupState         `json:"state"`
	Results         []setupApplyResult `json:"results"`
	Warnings        []setupWarning     `json:"warnings"`
	SecurePending   bool               `json:"securePending"`
	PendingDeadline *time.Time         `json:"pendingDeadline,omitempty"`
}

var setupProfiles = map[string]bool{
	"lab-cgnat": true, "vps-gateway": true, "lan-public": true,
	"existing-tailnet": true, "manual": true,
}
var setupAdminAccesses = map[string]bool{
	"lan": true, "tailnet": true, "public-https": true, "loopback": true,
}
var setupMeshPlans = map[string]bool{
	"existing-headscale": true, "existing-tailnet": true, "wireguard-only": true, "none": true,
}

func (s *Server) handleGetSetupState(w http.ResponseWriter, r *http.Request) {
	state, err := s.loadSetupState(r.Context())
	if err != nil {
		s.setupStateError(w, "load setup state", err)
		return
	}
	writeJSON(w, http.StatusOK, state)
}

func (s *Server) handleSetupPreflight(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, s.buildSetupPreflight(ctx))
}

func (s *Server) handleSetupPlan(w http.ResponseWriter, r *http.Request) {
	var request setupRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	if err := normalizeSetupRequest(&request); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	preflight := s.buildSetupPreflight(ctx)
	plan := s.buildSetupPlan(request, preflight)
	writeJSON(w, http.StatusOK, plan)
}

func (s *Server) handleSetupApply(w http.ResponseWriter, r *http.Request) {
	var request setupRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	if err := normalizeSetupRequest(&request); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	preflight := s.buildSetupPreflight(ctx)
	plan := s.buildSetupPlan(request, preflight)
	if blocked, ok := setupBlockingWarning(plan.Warnings); ok {
		message := blocked.Code
		if strings.TrimSpace(blocked.Detail) != "" {
			message += ": " + blocked.Detail
		}
		writeAPIError(w, http.StatusUnprocessableEntity, "setup_blocked", message)
		return
	}
	state, err := s.loadSetupState(ctx)
	if err != nil {
		s.setupStateError(w, "load setup state", err)
		return
	}
	previousState := state
	state.Profile = request.Profile
	state.AdminAccess = request.AdminAccess
	state.MeshPlan = request.MeshPlan
	state.UpdatedAt = time.Now().UTC()

	results := make([]setupApplyResult, 0)
	addResult := func(id, status, detail string) {
		results = append(results, setupApplyResult{ID: id, Status: status, Detail: detail})
	}
	saveStatus := "ok"
	if previousState.Profile == request.Profile && previousState.AdminAccess == request.AdminAccess && previousState.MeshPlan == request.MeshPlan {
		saveStatus = "unchanged"
	}
	addResult("save_profile", saveStatus, request.Profile+" · "+request.AdminAccess+" · "+request.MeshPlan)

	acmeEmail := strings.TrimSpace(request.ACMEEmail)
	acmeToken := strings.TrimSpace(request.CloudflareAPIToken)
	if acmeEmail != "" || acmeToken != "" {
		s.settingsMu.Lock()
		currentEmail := strings.TrimSpace(s.settings.ACMEEmail)
		s.settingsMu.Unlock()
		if acmeToken == "" && (acmeEmail == "" || acmeEmail == currentEmail) {
			addResult("acme_settings", "unchanged", "ACME settings unchanged")
		} else if err := s.applySetupACMESettings(ctx, acmeEmail, acmeToken); err != nil {
			addResult("acme_settings", "failed", err.Error())
		} else {
			addResult("acme_settings", "ok", "ACME settings updated")
		}
	}

	if request.MeshPlan == "existing-headscale" {
		if s.headscale == nil {
			addResult("headscale_connect", "failed", "Headscale management is not available on this instance")
		} else {
			existing, _ := s.headscale.Config(ctx)
			apiURL := firstNonEmpty(strings.TrimSpace(request.HeadscaleAPIURL), existing.APIURL)
			loginServer := firstNonEmpty(strings.TrimSpace(request.HeadscaleLoginServer), existing.LoginServer)
			status, err := s.headscale.UpdateConfig(ctx, apiURL, loginServer, request.HeadscaleAPIKey, false)
			if err != nil {
				addResult("headscale_connect", "failed", err.Error())
			} else {
				detail := "connected"
				if status.Version != nil {
					detail = status.Version.Version
				}
				addResult("headscale_connect", "ok", detail)
			}
		}
	}

	labSubnet := strings.TrimSpace(request.LabSubnet)
	if labSubnet != "" && (request.MeshPlan == "existing-headscale" || request.MeshPlan == "existing-tailnet") {
		routes, err := mesh.ValidateRoutes([]string{labSubnet})
		if err != nil {
			addResult("tailscale_advertise", "failed", err.Error())
		} else if s.mesh == nil || !s.mesh.Available() {
			addResult("tailscale_advertise", "failed", "tailscale is not installed on this host")
		} else {
			localStatus := s.mesh.Status(ctx)
			desired := append([]string{}, routes...)
			for _, existingRoute := range localStatus.AdvertisedRoutes {
				normalized, normalizeErr := mesh.ValidateRoutes([]string{existingRoute})
				if normalizeErr != nil || containsSetupString(desired, normalized[0]) {
					continue
				}
				desired = append(desired, normalized[0])
			}
			if err := s.mesh.SetAdvertiseRoutes(ctx, desired); err != nil {
				addResult("tailscale_advertise", "failed", err.Error())
			} else {
				detail := strings.Join(desired, ",")
				if s.headscale != nil {
					if cfg, cfgErr := s.headscale.Config(ctx); cfgErr == nil && cfg.APIKeyConfigured && cfg.APIURL != "" {
						if _, approveErr := s.autoApproveLocalRoutes(ctx, localStatus.TailscaleIPs, routes); approveErr != nil {
							addResult("tailscale_advertise", "warning", detail+": route advertised; automatic approval failed: "+approveErr.Error())
						} else {
							addResult("tailscale_advertise", "ok", detail)
						}
					} else {
						addResult("tailscale_advertise", "ok", detail+": route advertised; approve it from Headscale when visible")
					}
				} else {
					addResult("tailscale_advertise", "ok", detail)
				}
			}
		}
	}

	allowancesRequested := len(request.AllowedNetworks) > 0 || len(request.AllowedInterfaces) > 0 || strings.TrimSpace(request.NATInterface) != ""
	if s.firewall != nil {
		if allowancesRequested {
			natInterface := strings.TrimSpace(request.NATInterface)
			if setupAllowancesEqual(request.AllowedNetworks, request.AllowedInterfaces, natInterface, preflight.Firewall.AllowedNetworks, preflight.Firewall.AllowedInterfaces, strings.TrimSpace(preflight.Firewall.NATInterface)) {
				addResult("firewall_allowances", "unchanged", setupAllowanceSummary(request.AllowedNetworks, request.AllowedInterfaces, natInterface))
			} else if _, err := s.firewall.SetAllowances(ctx, request.AllowedNetworks, request.AllowedInterfaces, natInterface); err != nil {
				addResult("firewall_allowances", "failed", err.Error())
			} else {
				addResult("firewall_allowances", "ok", setupAllowanceSummary(request.AllowedNetworks, request.AllowedInterfaces, natInterface))
			}
		}
		if request.FirewallMode != "keep" {
			if preflight.Firewall.Mode == request.FirewallMode {
				addResult("firewall_mode", "unchanged", request.FirewallMode)
			} else if _, err := s.firewall.SetMode(ctx, firewall.Mode(request.FirewallMode)); err != nil {
				addResult("firewall_mode", "failed", err.Error())
			} else {
				addResult("firewall_mode", "ok", request.FirewallMode)
			}
		}
	} else if request.FirewallMode != "keep" || allowancesRequested {
		addResult("firewall", "skipped", "nftables firewall is not available on this host")
	}

	if request.MeshPlan == "wireguard-only" {
		addResult("wireguard_guidance", "skipped", "configure optional WireGuard in its panel")
	}

	if err := s.saveSetupState(ctx, state); err != nil {
		s.setupStateError(w, "save setup state", err)
		return
	}
	response := setupApplyResponse{
		State:    state,
		Results:  results,
		Warnings: plan.Warnings,
	}
	if s.firewall != nil {
		if fwStatus, err := s.firewall.Status(ctx); err == nil {
			response.SecurePending = fwStatus.SecurePending
			response.PendingDeadline = fwStatus.PendingDeadline
		}
	}
	writeJSON(w, http.StatusOK, response)
}

type setupCompleteRequest struct {
	Skipped bool `json:"skipped"`
}

func (s *Server) handleSetupComplete(w http.ResponseWriter, r *http.Request) {
	var request setupCompleteRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	state, err := s.loadSetupState(r.Context())
	if err != nil {
		s.setupStateError(w, "load setup state", err)
		return
	}
	state.Completed = true
	state.Skipped = request.Skipped
	state.UpdatedAt = time.Now().UTC()
	if err := s.saveSetupState(r.Context(), state); err != nil {
		s.setupStateError(w, "save setup state", err)
		return
	}
	writeJSON(w, http.StatusOK, state)
}

func (s *Server) handleSetupReset(w http.ResponseWriter, r *http.Request) {
	state, err := s.loadSetupState(r.Context())
	if err != nil {
		s.setupStateError(w, "load setup state", err)
		return
	}
	state.Completed = false
	state.Skipped = false
	state.UpdatedAt = time.Now().UTC()
	if err := s.saveSetupState(r.Context(), state); err != nil {
		s.setupStateError(w, "save setup state", err)
		return
	}
	writeJSON(w, http.StatusOK, state)
}

// setupStateError logs setup state failures without forwarding request-derived
// text into log lines; control characters are replaced before logging.
func (s *Server) setupStateError(w http.ResponseWriter, operation string, err error) {
	if err != nil {
		sanitized := strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return ' '
			}
			return r
		}, err.Error())
		s.logger.Error(operation, "error", sanitized)
	}
	writeAPIError(w, http.StatusInternalServerError, "internal_error", "The operation could not be completed.")
}

func (s *Server) loadSetupState(ctx context.Context) (setupState, error) {
	raw, err := s.store.GetSetting(ctx, setupStateSetting)
	if errors.Is(err, store.ErrNotFound) {
		return setupState{}, nil
	}
	if err != nil {
		return setupState{}, fmt.Errorf("load setup state: %w", err)
	}
	var state setupState
	if strings.TrimSpace(raw) == "" {
		return setupState{}, nil
	}
	if err := json.Unmarshal([]byte(raw), &state); err != nil {
		return setupState{}, nil
	}
	return state, nil
}

func (s *Server) saveSetupState(ctx context.Context, state setupState) error {
	payload, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("encode setup state: %w", err)
	}
	if err := s.store.SetSetting(ctx, setupStateSetting, string(payload)); err != nil {
		return fmt.Errorf("save setup state: %w", err)
	}
	return nil
}

func normalizeSetupRequest(request *setupRequest) error {
	request.Profile = strings.ToLower(strings.TrimSpace(request.Profile))
	if request.Profile == "" {
		return errors.New("setup profile is required")
	}
	if !setupProfiles[request.Profile] {
		return fmt.Errorf("unknown setup profile %q", request.Profile)
	}
	request.AdminAccess = strings.ToLower(strings.TrimSpace(request.AdminAccess))
	if request.AdminAccess == "" {
		request.AdminAccess = "lan"
	}
	if !setupAdminAccesses[request.AdminAccess] {
		return fmt.Errorf("unknown admin access option %q", request.AdminAccess)
	}
	request.MeshPlan = strings.ToLower(strings.TrimSpace(request.MeshPlan))
	if request.MeshPlan == "" {
		request.MeshPlan = "none"
	}
	if !setupMeshPlans[request.MeshPlan] {
		return fmt.Errorf("unknown mesh plan %q", request.MeshPlan)
	}
	request.FirewallMode = strings.ToLower(strings.TrimSpace(request.FirewallMode))
	if request.FirewallMode == "" {
		request.FirewallMode = "keep"
	}
	if request.FirewallMode == "private" {
		request.FirewallMode = string(firewall.ModeVPN)
	}
	if request.FirewallMode != "keep" && !firewall.ValidMode(request.FirewallMode) {
		return fmt.Errorf("unknown firewall mode %q", request.FirewallMode)
	}
	request.Domain = strings.TrimSpace(request.Domain)
	request.ACMEEmail = strings.TrimSpace(request.ACMEEmail)
	request.LabSubnet = strings.TrimSpace(request.LabSubnet)
	request.NATInterface = strings.TrimSpace(request.NATInterface)
	request.HeadscaleAPIURL = strings.TrimSpace(request.HeadscaleAPIURL)
	request.HeadscaleLoginServer = strings.TrimSpace(request.HeadscaleLoginServer)
	request.AllowedNetworks = normalizeStringSlice(request.AllowedNetworks)
	request.AllowedInterfaces = normalizeStringSlice(request.AllowedInterfaces)
	return nil
}

func (s *Server) buildSetupPreflight(ctx context.Context) setupPreflightResponse {
	hub := hostinfo.Snapshot()
	response := setupPreflightResponse{
		Hostname:     hub.Hostname,
		OS:           hub.OS,
		Kernel:       hub.Kernel,
		Arch:         hub.Arch,
		Interfaces:   []setupInterfaceInfo{},
		NetworkClass: "unknown",
		Panel: setupPanelInfo{
			ListenAddr:     s.listenAddr,
			LoopbackOnly:   loopbackListenAddr(s.listenAddr),
			SecureCookie:   s.secureCookie,
			TrustedProxies: len(s.trustedProxies),
		},
		Firewall:  setupFirewallInfo{AllowedNetworks: []string{}, AllowedInterfaces: []string{}},
		Tailscale: setupTailscaleInfo{IPs: []string{}, AdvertisedRoutes: []string{}},
		WireGuard: setupWireGuardInfo{},
		WAN:       setupWANInfo{},
		Suggested: setupSuggested{Profile: "manual", AdminAccess: "lan", MeshPlan: "none", FirewallMode: "local", AllowedNetworks: []string{}, AllowedInterfaces: []string{}},
		Warnings:  []setupWarning{},
	}

	interfaces, prefixesByInterface := collectSetupInterfaces()
	response.Interfaces = interfaces
	response.DefaultInterfaces = detectDefaultInterfaces()
	if len(response.DefaultInterfaces) > 0 {
		response.DefaultInterface = response.DefaultInterfaces[0]
	}
	if response.DefaultInterface != "" {
		if prefixes := prefixesByInterface[response.DefaultInterface]; len(prefixes) > 0 {
			response.WANAddress = prefixes[0].Addr().String()
			response.NetworkClass = classifySetupNetwork(prefixes[0].Addr())
		}
	}
	if response.NetworkClass == "unknown" {
		// Fall back to a public-facing interface address when route detection is unavailable.
		for _, iface := range interfaces {
			for _, prefix := range prefixesByInterface[iface.Name] {
				if prefix.Addr().Is4() && prefix.Addr().IsGlobalUnicast() && !prefix.Addr().IsPrivate() && classifySetupNetwork(prefix.Addr()) == "public" {
					response.WANAddress = prefix.Addr().String()
					response.NetworkClass = "public"
					break
				}
			}
			if response.NetworkClass == "public" {
				break
			}
		}
	}

	if s.nginx != nil {
		status := s.nginx.Status()
		response.Nginx = setupNginxInfo{
			Managed: status.Managed, BinaryAvailable: status.BinaryAvailable,
			Config: status.MainConfig, IncludeVerified: status.IncludeVerified,
			Ready: status.Ready, LastError: status.LastError,
		}
	}
	if s.firewall != nil {
		if status, err := s.firewall.Status(ctx); err == nil {
			response.Firewall = setupFirewallInfo{
				Supported: status.PlatformSupported, Mode: string(status.Mode),
				SecurePending:     status.SecurePending,
				AllowedNetworks:   append([]string{}, status.AllowedNetworks...),
				AllowedInterfaces: append([]string{}, status.AllowedInterfaces...),
				NATInterface:      status.NATInterface,
				WireGuardEnabled:  status.WireGuardEnabled, TailscaleTrusted: status.TailscaleTrusted,
			}
		}
	}
	if s.mesh != nil {
		meshCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		meshStatus := s.mesh.Status(meshCtx)
		cancel()
		response.Tailscale = setupTailscaleInfo{
			Installed: meshStatus.Installed, Connected: meshStatus.Connected,
			Hostname:         meshStatus.Hostname,
			IPs:              append([]string{}, meshStatus.TailscaleIPs...),
			AdvertisedRoutes: append([]string{}, meshStatus.AdvertisedRoutes...),
			LoginServer:      meshStatus.LoginServer,
		}
	}
	if s.headscale != nil {
		if cfg, err := s.headscale.Config(ctx); err == nil {
			response.Headscale = setupHeadscaleInfo{
				Configured: cfg.APIKeyConfigured && cfg.APIURL != "" && cfg.LoginServer != "",
				APIURL:     cfg.APIURL, LoginServer: cfg.LoginServer,
			}
			if response.Headscale.Configured {
				hsCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				status, statusErr := s.headscale.Status(hsCtx)
				cancel()
				if statusErr == nil {
					response.Headscale.Connected = status.Connected
					if status.Version != nil {
						response.Headscale.Version = status.Version.Version
					}
					response.Headscale.Error = status.Error
				} else {
					response.Headscale.Error = statusErr.Error()
				}
			}
		}
	}
	if s.wireGuard != nil {
		if cfg, err := s.wireGuard.Config(ctx); err == nil {
			response.WireGuard = setupWireGuardInfo{
				Supported: true, Enabled: cfg.Enabled,
				InterfaceName: cfg.InterfaceName, ListenPort: cfg.ListenPort,
			}
		}
	}
	if s.wan != nil {
		response.WAN.Supported = true
		if cfg, err := s.wan.Config(ctx); err == nil {
			response.WAN.Enabled = cfg.Enabled
			response.WAN.Interface = cfg.PPPInterface
		}
		if status, err := s.wan.Status(ctx); err == nil {
			response.WAN.Platform = status.PlatformSupported
			response.WAN.Connected = status.Connected
			response.WAN.Address = status.Address
		}
	}

	// Build safe firewall suggestions: LAN/private interfaces plus tailscale0,
	// never a detected default-route or configured WAN interface.
	uplinks := setupUplinkInterfaces(response)
	networkSet := map[string]bool{}
	interfaceSet := map[string]bool{}
	for _, iface := range interfaces {
		if uplinks[iface.Name] || !iface.Up || isVirtualSetupInterface(iface.Name) {
			continue
		}
		if iface.Name == "tailscale0" {
			interfaceSet[iface.Name] = true
			networkSet["100.64.0.0/10"] = true
			continue
		}
		private := false
		for _, prefix := range prefixesByInterface[iface.Name] {
			if prefix.Addr().Is4() && (prefix.Addr().IsPrivate() || classifySetupNetwork(prefix.Addr()) == "cgnat") {
				private = true
				if prefix.IsValid() && prefix.Addr().Is4() {
					networkSet[prefix.Masked().String()] = true
				}
			}
		}
		if private {
			interfaceSet[iface.Name] = true
		}
	}
	response.Suggested.AllowedInterfaces = sortedSetupKeys(interfaceSet)
	response.Suggested.AllowedNetworks = sortedSetupKeys(networkSet)
	if strings.HasPrefix(response.DefaultInterface, "ppp") {
		response.Suggested.NATInterface = response.DefaultInterface
	}

	// Suggested profile and admin path.
	switch response.NetworkClass {
	case "cgnat":
		response.Suggested.Profile = "lab-cgnat"
		response.Suggested.AdminAccess = "lan"
		if response.Tailscale.Installed && response.Tailscale.Connected {
			response.Suggested.AdminAccess = "tailnet"
		}
	case "private":
		response.Suggested.Profile = "lab-cgnat"
		response.Suggested.AdminAccess = "lan"
	case "public":
		response.Suggested.Profile = "vps-gateway"
		response.Suggested.AdminAccess = "public-https"
	default:
		response.Suggested.Profile = "manual"
		response.Suggested.AdminAccess = "lan"
	}
	switch {
	case response.Headscale.Connected:
		response.Suggested.MeshPlan = "existing-headscale"
	case response.Tailscale.Installed && response.Tailscale.Connected:
		response.Suggested.MeshPlan = "existing-tailnet"
	case response.NetworkClass == "cgnat":
		response.Suggested.MeshPlan = "existing-headscale"
	default:
		response.Suggested.MeshPlan = "none"
	}

	if response.Nginx.Managed && !response.Nginx.BinaryAvailable {
		response.Warnings = append(response.Warnings, setupWarning{Code: "nginx_unavailable", Severity: "warning"})
	} else if response.Nginx.Managed && !response.Nginx.Ready {
		response.Warnings = append(response.Warnings, setupWarning{Code: "nginx_not_ready", Severity: "warning", Detail: response.Nginx.LastError})
	}
	if response.NetworkClass == "cgnat" {
		response.Warnings = append(response.Warnings, setupWarning{Code: "cgnat_detected", Severity: "info", Detail: response.WANAddress})
	} else if response.NetworkClass == "private" {
		response.Warnings = append(response.Warnings, setupWarning{Code: "private_wan", Severity: "info", Detail: response.WANAddress})
	}
	if response.Firewall.Supported && response.Firewall.SecurePending {
		response.Warnings = append(response.Warnings, setupWarning{Code: "firewall_pending", Severity: "warning"})
	}
	if response.Headscale.Configured && !response.Headscale.Connected {
		response.Warnings = append(response.Warnings, setupWarning{Code: "headscale_unreachable", Severity: "warning", Detail: response.Headscale.Error})
	}
	return response
}

func (s *Server) buildSetupPlan(request setupRequest, preflight setupPreflightResponse) setupPlanResponse {
	plan := setupPlanResponse{
		Profile: request.Profile, AdminAccess: request.AdminAccess,
		MeshPlan: request.MeshPlan, FirewallMode: request.FirewallMode,
		Actions: []setupAction{}, Warnings: append([]setupWarning{}, preflight.Warnings...),
	}
	addAction := func(id, status, detail string) {
		plan.Actions = append(plan.Actions, setupAction{ID: id, Status: status, Detail: detail})
	}
	addWarning := func(code, severity, detail string) {
		for _, existing := range plan.Warnings {
			if existing.Code == code && existing.Detail == detail {
				return
			}
		}
		plan.Warnings = append(plan.Warnings, setupWarning{Code: code, Severity: severity, Detail: detail})
	}
	for _, warning := range setupSafetyWarnings(request, preflight) {
		addWarning(warning.Code, warning.Severity, warning.Detail)
	}
	hasError := func(code string) bool {
		for _, warning := range plan.Warnings {
			if warning.Code == code && warning.Severity == "error" {
				return true
			}
		}
		return false
	}

	addAction("save_profile", "ready", request.Profile+" · "+request.AdminAccess+" · "+request.MeshPlan)
	addAction("admin_access_guidance", "manual", request.AdminAccess)

	if request.ACMEEmail != "" || request.CloudflareAPIToken != "" {
		if hasError("invalid_acme_email") {
			addAction("acme_settings", "blocked", "ACME email is invalid")
		} else {
			addAction("acme_settings", "ready", "ACME/Cloudflare settings will be updated")
		}
	}
	if request.MeshPlan == "existing-headscale" {
		apiURL := firstNonEmpty(request.HeadscaleAPIURL, preflight.Headscale.APIURL)
		loginServer := firstNonEmpty(request.HeadscaleLoginServer, preflight.Headscale.LoginServer)
		if hasError("headscale_missing_credentials") || apiURL == "" || loginServer == "" {
			addAction("headscale_connect", "blocked", "Headscale API URL, login server and API key are required")
			addWarning("headscale_missing_credentials", "error", "")
		} else {
			addAction("headscale_connect", "ready", apiURL+" · "+loginServer)
		}
	}
	if request.MeshPlan == "wireguard-only" {
		addAction("wireguard_guidance", "manual", "optional standalone WireGuard")
	}
	labSubnet := strings.TrimSpace(request.LabSubnet)
	if labSubnet != "" && (request.MeshPlan == "existing-headscale" || request.MeshPlan == "existing-tailnet") {
		if routes, err := mesh.ValidateRoutes([]string{labSubnet}); err != nil {
			addAction("tailscale_advertise", "blocked", err.Error())
			addWarning("invalid_lab_subnet", "error", err.Error())
		} else if !preflight.Tailscale.Installed {
			addAction("tailscale_advertise", "blocked", "Tailscale is not installed on this host")
			addWarning("tailscale_not_installed_for_advertise", "error", "")
		} else {
			addAction("tailscale_advertise", "ready", strings.Join(routes, ","))
		}
	}
	if len(request.AllowedNetworks) > 0 || len(request.AllowedInterfaces) > 0 || strings.TrimSpace(request.NATInterface) != "" {
		if allowanceErr := validateSetupFirewallAllowances(request); allowanceErr != nil {
			addAction("firewall_allowances", "blocked", allowanceErr.Error())
		} else if !preflight.Firewall.Supported {
			addAction("firewall_allowances", "blocked", "nftables firewall is not available on this host")
			addWarning("firewall_unavailable", "error", "")
		} else {
			addAction("firewall_allowances", "ready", setupAllowanceSummary(request.AllowedNetworks, request.AllowedInterfaces, request.NATInterface))
		}
	}
	if request.FirewallMode != "keep" {
		if !preflight.Firewall.Supported {
			addAction("firewall_mode", "blocked", "nftables firewall is not available on this host")
			addWarning("firewall_unavailable", "error", "")
		} else if hasError("admin_lockout_risk") {
			addAction("firewall_mode", "blocked", "the selected admin path would not survive this firewall mode")
		} else {
			addAction("firewall_mode", "ready", request.FirewallMode)
		}
	}
	return plan
}

func setupBlockingWarning(warnings []setupWarning) (setupWarning, bool) {
	for _, warning := range warnings {
		if warning.Severity == "error" {
			return warning, true
		}
	}
	return setupWarning{}, false
}

func setupUplinkInterfaces(preflight setupPreflightResponse) map[string]bool {
	uplinks := map[string]bool{}
	if name := strings.TrimSpace(preflight.DefaultInterface); name != "" {
		uplinks[name] = true
	}
	for _, name := range preflight.DefaultInterfaces {
		if name = strings.TrimSpace(name); name != "" {
			uplinks[name] = true
		}
	}
	if name := strings.TrimSpace(preflight.WAN.Interface); name != "" {
		uplinks[name] = true
	}
	return uplinks
}

func setupEffectiveAllowances(request setupRequest, preflight setupPreflightResponse) ([]string, []string, string) {
	if len(request.AllowedNetworks) > 0 || len(request.AllowedInterfaces) > 0 || strings.TrimSpace(request.NATInterface) != "" {
		return request.AllowedNetworks, request.AllowedInterfaces, strings.TrimSpace(request.NATInterface)
	}
	return preflight.Firewall.AllowedNetworks, preflight.Firewall.AllowedInterfaces, strings.TrimSpace(preflight.Firewall.NATInterface)
}

func validateSetupFirewallAllowances(request setupRequest) error {
	if len(request.AllowedNetworks) == 0 && len(request.AllowedInterfaces) == 0 && strings.TrimSpace(request.NATInterface) == "" {
		return nil
	}
	return firewall.Validate(firewall.Input{
		Mode:              firewall.ModeLocal,
		SSHPort:           firewall.DefaultSSHPort,
		AllowedSources:    request.AllowedNetworks,
		AllowedInterfaces: request.AllowedInterfaces,
		NATInterface:      strings.TrimSpace(request.NATInterface),
	})
}

// setupSafetyWarnings collects preview and precondition warnings. Any warning
// with severity "error" blocks apply before a single section is changed.
func setupSafetyWarnings(request setupRequest, preflight setupPreflightResponse) []setupWarning {
	warnings := []setupWarning{}
	add := func(code, severity, detail string) {
		for _, existing := range warnings {
			if existing.Code == code && existing.Detail == detail {
				return
			}
		}
		warnings = append(warnings, setupWarning{Code: code, Severity: severity, Detail: detail})
	}

	if request.AdminAccess == "tailnet" && !(preflight.Tailscale.Installed && preflight.Tailscale.Connected) {
		add("tailnet_not_connected", "warning", "")
	}
	if request.AdminAccess == "public-https" && request.Domain == "" {
		add("domain_required", "warning", "")
	}
	if request.ACMEEmail != "" {
		if _, err := certificate.ValidateEmail(request.ACMEEmail); err != nil {
			add("invalid_acme_email", "error", err.Error())
		}
	}
	uplinks := setupUplinkInterfaces(preflight)
	for _, iface := range request.AllowedInterfaces {
		if uplinks[iface] {
			add("wan_in_trusted_interfaces", "error", iface)
		}
	}
	if err := validateSetupFirewallAllowances(request); err != nil {
		add("invalid_firewall_allowances", "error", err.Error())
	}
	if request.MeshPlan == "existing-headscale" {
		apiURL := firstNonEmpty(request.HeadscaleAPIURL, preflight.Headscale.APIURL)
		loginServer := firstNonEmpty(request.HeadscaleLoginServer, preflight.Headscale.LoginServer)
		hasKey := request.HeadscaleAPIKey != "" || preflight.Headscale.Configured
		if apiURL == "" || loginServer == "" || !hasKey {
			add("headscale_missing_credentials", "error", "")
		}
	}
	labSubnet := strings.TrimSpace(request.LabSubnet)
	if labSubnet != "" && (request.MeshPlan == "existing-headscale" || request.MeshPlan == "existing-tailnet") {
		if _, err := mesh.ValidateRoutes([]string{labSubnet}); err != nil {
			add("invalid_lab_subnet", "error", err.Error())
		} else if !preflight.Tailscale.Installed {
			add("tailscale_not_installed_for_advertise", "error", "")
		}
	}
	if request.FirewallMode == string(firewall.ModeVPN) {
		add("private_firewall_confirm", "warning", "")
		_, interfaces, _ := setupEffectiveAllowances(request, preflight)
		switch request.AdminAccess {
		case "public-https":
			// vpn mode only keeps HTTP/HTTPS open on trusted interfaces, so a
			// public-https admin path would be cut off immediately.
			add("admin_lockout_risk", "error", "public-https")
		case "tailnet":
			if !(preflight.Tailscale.Installed && preflight.Tailscale.Connected) {
				add("admin_lockout_risk", "error", "tailnet")
			} else if !containsSetupString(interfaces, "tailscale0") {
				add("admin_lockout_risk", "error", "tailscale0")
			}
		case "lan":
			safeLAN := false
			for _, iface := range interfaces {
				if uplinks[iface] || iface == "tailscale0" || iface == "lo" || isVirtualSetupInterface(iface) {
					continue
				}
				safeLAN = true
				break
			}
			if !safeLAN {
				add("admin_lockout_risk", "error", "lan")
			}
		}
	}
	if request.FirewallMode == string(firewall.ModePublic) {
		add("public_firewall_exposure", "warning", "")
	}
	return warnings
}

func setupAllowancesEqual(networksA, interfacesA []string, natA string, networksB, interfacesB []string, natB string) bool {
	return setupStringSetEqual(networksA, networksB) &&
		setupStringSetEqual(interfacesA, interfacesB) &&
		strings.TrimSpace(natA) == strings.TrimSpace(natB)
}

func setupStringSetEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	counts := map[string]int{}
	for _, value := range a {
		counts[value]++
	}
	for _, value := range b {
		counts[value]--
		if counts[value] < 0 {
			return false
		}
	}
	return true
}

func (s *Server) applySetupACMESettings(ctx context.Context, email, token string) error {
	s.certificateMu.Lock()
	defer s.certificateMu.Unlock()
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	update := settings.Update{}
	if email != "" {
		update.ACMEEmail = &email
	}
	if token != "" {
		update.CloudflareAPIToken = &token
	}
	updated, err := settings.Apply(ctx, s.store, s.dataDir, s.settingsDefaults, s.settings, update)
	if err != nil {
		return err
	}
	if configurable, ok := s.certificateIssuer.(certificate.ConfigurableIssuer); ok {
		configurable.Configure(updated.CloudflareToken, updated.ACMEStaging, updated.ACMEDNSResolvers)
	}
	s.settings = updated
	return nil
}

func collectSetupInterfaces() ([]setupInterfaceInfo, map[string][]netip.Prefix) {
	result := make([]setupInterfaceInfo, 0)
	prefixesByInterface := map[string][]netip.Prefix{}
	ifaces, err := net.Interfaces()
	if err != nil {
		return result, prefixesByInterface
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		item := setupInterfaceInfo{
			Name: iface.Name, Up: iface.Flags&net.FlagUp != 0,
			Addresses: []string{}, Prefixes: []string{},
		}
		for _, addr := range addrs {
			prefix, parseErr := netip.ParsePrefix(addr.String())
			if parseErr != nil {
				continue
			}
			prefix = prefix.Masked()
			if prefix.Addr().Is4() {
				item.Addresses = append(item.Addresses, prefix.Addr().String())
			}
			if prefix.Addr().Is4() || prefix.Addr().Is6() {
				item.Prefixes = append(item.Prefixes, prefix.String())
				prefixesByInterface[iface.Name] = append(prefixesByInterface[iface.Name], prefix)
			}
		}
		sort.Strings(item.Addresses)
		sort.Strings(item.Prefixes)
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result, prefixesByInterface
}

func detectDefaultInterfaces() []string {
	if runtime.GOOS != "linux" {
		return nil
	}
	seen := map[string]bool{}
	result := []string{}
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || name == "lo" || seen[name] {
			return
		}
		seen[name] = true
		result = append(result, name)
	}
	// IPv4 default routes from /proc/net/route. The destination column is
	// little-endian hex; 00000000 denotes the default route.
	if data, err := os.ReadFile("/proc/net/route"); err == nil {
		for index, line := range strings.Split(string(data), "\n") {
			if index == 0 || strings.TrimSpace(line) == "" {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[1] == "00000000" {
				add(fields[0])
			}
		}
	}
	// IPv6 default routes from /proc/net/ipv6_route. Dest and prefix length
	// are the first two columns; the interface name is the tenth.
	if data, err := os.ReadFile("/proc/net/ipv6_route"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 10 &&
				fields[0] == "00000000000000000000000000000000" &&
				fields[1] == "00" {
				add(fields[9])
			}
		}
	}
	return result
}

func classifySetupNetwork(addr netip.Addr) string {
	if !addr.IsValid() {
		return "unknown"
	}
	addr = addr.Unmap()
	if addr.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(addr) {
		return "cgnat"
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return "private"
	}
	if addr.IsGlobalUnicast() {
		return "public"
	}
	return "unknown"
}

func isVirtualSetupInterface(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "docker") || strings.HasPrefix(lower, "br-") ||
		strings.HasPrefix(lower, "veth") || strings.HasPrefix(lower, "virbr") ||
		strings.HasPrefix(lower, "cni") {
		return true
	}
	return false
}

func loopbackListenAddr(addr string) bool {
	if strings.TrimSpace(addr) == "" {
		return false
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		host = strings.TrimSpace(addr)
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func setupAllowanceSummary(networks, interfaces []string, nat string) string {
	parts := make([]string, 0, 3)
	if len(interfaces) > 0 {
		parts = append(parts, "ifaces: "+strings.Join(interfaces, ", "))
	}
	if len(networks) > 0 {
		parts = append(parts, "networks: "+strings.Join(networks, ", "))
	}
	if strings.TrimSpace(nat) != "" {
		parts = append(parts, "nat: "+strings.TrimSpace(nat))
	}
	return strings.Join(parts, " · ")
}

func containsSetupString(values []string, target string) bool {
	for _, value := range values {
		if strings.TrimSpace(value) == target {
			return true
		}
	}
	return false
}

func sortedSetupKeys(values map[string]bool) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
