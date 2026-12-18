package server

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/brooqs/quietgateway/internal/certificate"
	"github.com/brooqs/quietgateway/internal/hostinfo"
	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/nodehub"
)

const (
	dashboardTimeout          = 12 * time.Second
	dashboardNodeTimeout      = 8 * time.Second
	dashboardNodeFreshness    = 10 * time.Minute
	dashboardCertWarnDays     = 30
	dashboardRefreshInterval  = 15 * time.Second
	dashboardHistoryInterval  = time.Minute
	dashboardHistoryRetention = 7 * 24 * time.Hour
	dashboardHistoryMaxPoints = 240
)

// dashboardState holds the latest background-collected dashboard snapshot.
// The snapshot is immutable once published, so reads only need to copy the
// pointer under the read lock.
type dashboardState struct {
	mu        sync.RWMutex
	snapshot  *dashboardResponse
	refreshMu sync.Mutex
	startOnce sync.Once
}

type dashboardResponse struct {
	GeneratedAt  time.Time              `json:"generatedAt"`
	Version      string                 `json:"version"`
	Hub          hostinfo.Metrics       `json:"hub"`
	Nodes        []dashboardNode        `json:"nodes"`
	Summary      dashboardSummary       `json:"summary"`
	Services     []dashboardService     `json:"services"`
	Certificates []dashboardCertificate `json:"certificates"`
	Alerts       []dashboardAlert       `json:"alerts"`
}

type dashboardNode struct {
	ID            int64                `json:"id"`
	Name          string               `json:"name"`
	URL           string               `json:"url"`
	Version       string               `json:"version,omitempty"`
	LastError     string               `json:"lastError,omitempty"`
	LastSeenAt    *time.Time           `json:"lastSeenAt,omitempty"`
	SSHConfigured bool                 `json:"sshConfigured"`
	Metrics       *nodehub.NodeMetrics `json:"metrics,omitempty"`
	MetricsError  string               `json:"metricsError,omitempty"`
	Online        bool                 `json:"online"`
}

type dashboardSummary struct {
	ProxyHosts         int `json:"proxyHosts"`
	ActiveProxyHosts   int `json:"activeProxyHosts"`
	LocalProxyHosts    int `json:"localProxyHosts"`
	EdgeProxyHosts     int `json:"edgeProxyHosts"`
	Certificates       int `json:"certificates"`
	CertificatesReady  int `json:"certificatesReady"`
	CertificatesError  int `json:"certificatesError"`
	CertificatesExpiry int `json:"certificatesExpiring"`
	AccessLists        int `json:"accessLists"`

	EdgeNodes       int `json:"edgeNodes"`
	EdgeNodesOnline int `json:"edgeNodesOnline"`

	HeadscaleConfigured bool   `json:"headscaleConfigured"`
	HeadscaleConnected  bool   `json:"headscaleConnected"`
	HeadscaleVersion    string `json:"headscaleVersion,omitempty"`
	HeadscaleUsers      int    `json:"headscaleUsers"`
	HeadscaleNodes      int    `json:"headscaleNodes"`
	HeadscaleOnline     int    `json:"headscaleOnline"`

	WireGuardEnabled   bool `json:"wireguardEnabled"`
	WireGuardPeers     int  `json:"wireguardPeers"`
	WireGuardConnected int  `json:"wireguardConnected"`

	TailscaleInstalled bool     `json:"tailscaleInstalled"`
	TailscaleConnected bool     `json:"tailscaleConnected"`
	TailscaleIPs       []string `json:"tailscaleIps"`

	WANEnabled       bool   `json:"wanEnabled"`
	WANConnected     bool   `json:"wanConnected"`
	WANInterface     string `json:"wanInterface,omitempty"`
	WANAddress       string `json:"wanAddress,omitempty"`
	WANUptimeSeconds int64  `json:"wanUptimeSeconds"`

	FirewallSupported    bool     `json:"firewallSupported"`
	FirewallMode         string   `json:"firewallMode"`
	FirewallPending      bool     `json:"firewallPending"`
	FirewallNetworks     []string `json:"firewallAllowedNetworks"`
	FirewallInterfaces   []string `json:"firewallAllowedInterfaces"`
	FirewallNATInterface string   `json:"firewallNatInterface,omitempty"`

	NginxManaged bool `json:"nginxManaged"`
	NginxReady   bool `json:"nginxReady"`
}

type dashboardService struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Value   string `json:"value,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Section string `json:"section,omitempty"`
}

type dashboardCertificate struct {
	ID       int64      `json:"id"`
	Name     string     `json:"name"`
	Domains  []string   `json:"domains"`
	Provider string     `json:"provider"`
	Status   string     `json:"status"`
	NotAfter *time.Time `json:"notAfter,omitempty"`
	DaysLeft *int       `json:"daysLeft,omitempty"`
}

type dashboardAlert struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Name     string `json:"name,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Section  string `json:"section,omitempty"`
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	// The background collector keeps this snapshot warm so the panel opens
	// instantly instead of waiting for SSH nodes, Headscale and service
	// probes on every page load. If the collector has not published its
	// first snapshot yet (for example immediately after startup, or in unit
	// tests without a collector), fall back to an on-demand build.
	if snapshot := s.cachedDashboard(); snapshot != nil {
		writeJSON(w, http.StatusOK, snapshot)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), dashboardTimeout)
	defer cancel()
	writeJSON(w, http.StatusOK, s.buildDashboard(ctx))
}

func (s *Server) handleDashboardRefresh(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), dashboardTimeout)
	defer cancel()
	writeJSON(w, http.StatusOK, s.collectDashboard(ctx))
}

func (s *Server) cachedDashboard() *dashboardResponse {
	s.dashboard.mu.RLock()
	snapshot := s.dashboard.snapshot
	s.dashboard.mu.RUnlock()
	return snapshot
}

// collectDashboard builds a fresh snapshot, serializes concurrent builds and
// publishes the result for subsequent cached dashboard reads.
func (s *Server) collectDashboard(ctx context.Context) *dashboardResponse {
	s.dashboard.refreshMu.Lock()
	defer s.dashboard.refreshMu.Unlock()
	snapshot := s.buildDashboard(ctx)
	s.dashboard.mu.Lock()
	s.dashboard.snapshot = &snapshot
	s.dashboard.mu.Unlock()
	return &snapshot
}

func (s *Server) buildDashboard(ctx context.Context) dashboardResponse {
	now := time.Now().UTC()
	response := dashboardResponse{
		GeneratedAt:  now,
		Version:      s.version,
		Hub:          hostinfo.Snapshot(),
		Nodes:        []dashboardNode{},
		Services:     []dashboardService{},
		Certificates: []dashboardCertificate{},
		Alerts:       []dashboardAlert{},
	}
	response.Summary.TailscaleIPs = []string{}
	response.Summary.FirewallNetworks = []string{}
	response.Summary.FirewallInterfaces = []string{}

	hosts, _ := s.store.ListProxyHosts(ctx)
	certs, _ := s.store.ListCertificates(ctx)
	accessLists, _ := s.store.ListAccessLists(ctx)

	response.Summary.ProxyHosts = len(hosts)
	for _, host := range hosts {
		if host.Enabled {
			response.Summary.ActiveProxyHosts++
		}
		if host.NodeID == 0 {
			response.Summary.LocalProxyHosts++
		} else {
			response.Summary.EdgeProxyHosts++
		}
	}
	response.Summary.AccessLists = len(accessLists)

	response.Summary.Certificates = len(certs)
	for _, cert := range certs {
		if cert.Status == certificate.StatusIssued {
			response.Summary.CertificatesReady++
		}
		if cert.Status == certificate.StatusError {
			response.Summary.CertificatesError++
			response.Alerts = append(response.Alerts, dashboardAlert{
				Code: "cert_error", Severity: "error", Name: cert.Name,
				Detail: cert.LastError, Section: "certificates",
			})
		}
		item := dashboardCertificate{
			ID: cert.ID, Name: cert.Name, Domains: cert.Domains,
			Provider: cert.Provider, Status: cert.Status, NotAfter: cert.NotAfter,
		}
		if cert.NotAfter != nil {
			days := int(cert.NotAfter.Sub(now).Hours() / 24)
			item.DaysLeft = &days
			if cert.Status == certificate.StatusIssued && days <= dashboardCertWarnDays {
				response.Summary.CertificatesExpiry++
			}
			if cert.Status == certificate.StatusIssued && days < 0 {
				response.Alerts = append(response.Alerts, dashboardAlert{
					Code: "cert_expired", Severity: "error", Name: cert.Name,
					Section: "certificates",
				})
			} else if cert.Status == certificate.StatusIssued && days <= 14 {
				response.Alerts = append(response.Alerts, dashboardAlert{
					Code: "cert_expiring", Severity: "warning", Name: cert.Name,
					Detail: fmt.Sprintf("%d", days), Section: "certificates",
				})
			}
		}
		response.Certificates = append(response.Certificates, item)
	}
	sort.SliceStable(response.Certificates, func(i, j int) bool {
		left, right := response.Certificates[i], response.Certificates[j]
		if left.DaysLeft == nil {
			return false
		}
		if right.DaysLeft == nil {
			return true
		}
		if *left.DaysLeft != *right.DaysLeft {
			return *left.DaysLeft < *right.DaysLeft
		}
		return left.Name < right.Name
	})

	// Edge nodes: list first, then collect SSH metrics concurrently so one
	// unreachable VPS cannot delay the rest of the dashboard.
	if s.nodeHub != nil {
		nodes, err := s.nodeHub.List(ctx)
		if err == nil {
			views := make([]dashboardNode, len(nodes))
			var wg sync.WaitGroup
			for index, edgeNode := range nodes {
				views[index] = dashboardNode{
					ID: edgeNode.ID, Name: edgeNode.Name, URL: edgeNode.URL,
					Version: edgeNode.Version, LastError: edgeNode.LastError,
					LastSeenAt:    edgeNode.LastSeenAt,
					SSHConfigured: edgeNode.SSHHost != "" && edgeNode.SSHPort > 0 && edgeNode.SSHUser != "",
				}
				wg.Add(1)
				go func(index int, edgeNode model.EdgeNode) {
					defer wg.Done()
					nodeCtx, cancel := context.WithTimeout(ctx, dashboardNodeTimeout)
					defer cancel()
					metrics, metricErr := s.nodeHub.Metrics(nodeCtx, edgeNode.ID)
					if metricErr != nil {
						message := metricErr.Error()
						if len(message) > 300 {
							message = message[:300] + "…"
						}
						views[index].MetricsError = message
					} else {
						views[index].Metrics = &metrics
					}
				}(index, edgeNode)
			}
			wg.Wait()
			response.Nodes = views
		}
	}
	response.Summary.EdgeNodes = len(response.Nodes)
	for index := range response.Nodes {
		node := &response.Nodes[index]
		fresh := node.LastSeenAt != nil && now.Sub(*node.LastSeenAt) <= dashboardNodeFreshness
		node.Online = node.Metrics != nil || (fresh && node.LastError == "")
		if node.Online {
			response.Summary.EdgeNodesOnline++
		} else if node.LastError != "" {
			response.Alerts = append(response.Alerts, dashboardAlert{
				Code: "node_error", Severity: "error", Name: node.Name,
				Detail: node.LastError, Section: "hosts",
			})
		} else {
			response.Alerts = append(response.Alerts, dashboardAlert{
				Code: "node_offline", Severity: "warning", Name: node.Name,
				Section: "hosts",
			})
		}
	}

	// Nginx
	if s.nginx != nil {
		status := s.nginx.Status()
		response.Summary.NginxManaged = status.Managed
		response.Summary.NginxReady = status.Ready
		service := dashboardService{ID: "nginx", Section: "hosts"}
		switch {
		case !status.Managed:
			service.Status = "disabled"
		case status.Ready:
			service.Status = "ok"
			service.Value = status.GeneratedConfig
		case !status.BinaryAvailable:
			service.Status = "error"
			service.Detail = "nginx binary not found"
		case !status.IncludeVerified:
			service.Status = "error"
			service.Detail = "managed include is not verified"
		default:
			service.Status = "warning"
			service.Detail = status.LastError
			if service.Detail == "" {
				service.Detail = "configuration has not been applied yet"
			}
		}
		response.Services = append(response.Services, service)
		if status.Managed && !status.Ready {
			response.Alerts = append(response.Alerts, dashboardAlert{
				Code: "nginx_not_ready", Severity: "warning",
				Detail: status.LastError, Section: "hosts",
			})
		}
	}

	// WAN
	var wanCfg model.WANConfig
	if s.wan != nil {
		if cfg, err := s.wan.Config(ctx); err == nil {
			wanCfg = cfg
		}
		status, err := s.wan.Status(ctx)
		response.Summary.WANEnabled = wanCfg.Enabled
		response.Summary.WANInterface = wanCfg.PPPInterface
		service := dashboardService{ID: "wan", Section: "wan"}
		if err != nil {
			service.Status = "error"
			service.Detail = err.Error()
		} else if !wanCfg.Enabled {
			service.Status = "disabled"
			service.Value = wanCfg.PPPInterface
		} else {
			response.Summary.WANConnected = status.Connected
			response.Summary.WANAddress = status.Address
			response.Summary.WANUptimeSeconds = status.UptimeSeconds
			service.Value = wanCfg.PPPInterface
			if status.Address != "" {
				service.Value = fmt.Sprintf("%s · %s", wanCfg.PPPInterface, status.Address)
			}
			if status.Connected {
				service.Status = "ok"
			} else {
				service.Status = "error"
				response.Alerts = append(response.Alerts, dashboardAlert{
					Code: "wan_down", Severity: "error", Section: "wan",
				})
			}
		}
		response.Services = append(response.Services, service)
	}

	// Firewall
	if s.firewall != nil {
		status, err := s.firewall.Status(ctx)
		service := dashboardService{ID: "firewall", Section: "firewall"}
		if err != nil {
			service.Status = "error"
			service.Detail = err.Error()
		} else {
			response.Summary.FirewallSupported = status.PlatformSupported
			response.Summary.FirewallMode = string(status.Mode)
			response.Summary.FirewallPending = status.SecurePending
			if status.AllowedNetworks != nil {
				response.Summary.FirewallNetworks = status.AllowedNetworks
			}
			if status.AllowedInterfaces != nil {
				response.Summary.FirewallInterfaces = status.AllowedInterfaces
			}
			response.Summary.FirewallNATInterface = status.NATInterface
			service.Value = string(status.Mode)
			if status.SecurePending {
				service.Status = "warning"
				response.Alerts = append(response.Alerts, dashboardAlert{
					Code: "firewall_pending", Severity: "error", Section: "firewall",
				})
			} else {
				service.Status = "ok"
			}
		}
		response.Services = append(response.Services, service)
	}

	// WireGuard
	if s.wireGuard != nil {
		cfg, cfgErr := s.wireGuard.Config(ctx)
		service := dashboardService{ID: "wireguard", Section: "wireguard"}
		if cfgErr != nil {
			service.Status = "error"
			service.Detail = cfgErr.Error()
		} else {
			response.Summary.WireGuardEnabled = cfg.Enabled
			peers, peersErr := s.wireGuard.Peers(ctx)
			if peersErr != nil {
				service.Status = "error"
				service.Detail = peersErr.Error()
			} else {
				response.Summary.WireGuardPeers = len(peers)
				for _, peer := range peers {
					if peer.Enabled && peer.LastHandshake != nil && now.Sub(*peer.LastHandshake) <= 3*time.Minute {
						response.Summary.WireGuardConnected++
					}
				}
				service.Value = fmt.Sprintf("%s:%d", cfg.InterfaceName, cfg.ListenPort)
				if cfg.Enabled {
					service.Status = "ok"
				} else {
					service.Status = "disabled"
				}
			}
		}
		response.Services = append(response.Services, service)
	}

	// Tailscale mesh client on the hub
	if s.mesh != nil {
		status := s.mesh.Status(ctx)
		response.Summary.TailscaleInstalled = status.Installed
		response.Summary.TailscaleConnected = status.Connected
		if status.TailscaleIPs != nil {
			response.Summary.TailscaleIPs = status.TailscaleIPs
		}
		service := dashboardService{ID: "tailscale", Section: "headscale"}
		if !status.Installed {
			service.Status = "disabled"
		} else if status.Connected {
			service.Status = "ok"
			if len(status.TailscaleIPs) > 0 {
				service.Value = status.TailscaleIPs[0]
			}
		} else {
			service.Status = "warning"
			response.Alerts = append(response.Alerts, dashboardAlert{
				Code: "tailscale_disconnected", Severity: "warning", Section: "headscale",
			})
		}
		response.Services = append(response.Services, service)
	}

	// Headscale control plane
	if s.headscale != nil {
		status, err := s.headscale.Status(ctx)
		service := dashboardService{ID: "headscale", Section: "headscale"}
		if err != nil {
			service.Status = "error"
			service.Detail = err.Error()
		} else {
			response.Summary.HeadscaleConfigured = status.Configured
			response.Summary.HeadscaleConnected = status.Connected
			if status.Configured && status.Connected {
				service.Status = "ok"
				if status.Version != nil {
					service.Value = status.Version.Version
					response.Summary.HeadscaleVersion = status.Version.Version
				}
				if overview, overviewErr := s.headscale.Overview(ctx); overviewErr == nil {
					response.Summary.HeadscaleUsers = overview.UserCount
					response.Summary.HeadscaleNodes = overview.NodeCount
					response.Summary.HeadscaleOnline = overview.OnlineNodes
				}
			} else if status.Configured {
				service.Status = "error"
				service.Detail = status.Error
				response.Alerts = append(response.Alerts, dashboardAlert{
					Code: "headscale_disconnected", Severity: "error",
					Detail: status.Error, Section: "headscale",
				})
			} else {
				service.Status = "disabled"
			}
		}
		response.Services = append(response.Services, service)
	}

	sort.SliceStable(response.Alerts, func(i, j int) bool {
		return severityRank(response.Alerts[i].Severity) < severityRank(response.Alerts[j].Severity)
	})
	return response
}

func severityRank(value string) int {
	switch value {
	case "error":
		return 0
	case "warning":
		return 1
	default:
		return 2
	}
}
