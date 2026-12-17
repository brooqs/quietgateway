// Package mesh manages the local Tailscale client of the host QuietGateway
// runs on. It is used by the two-mode mesh setup wizard: in lab-gateway
// (CGNAT) mode QuietGateway advertises the lab LAN subnet to Headscale and
// approves the route.
package mesh

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"
)

// Status describes the local Tailscale client.
type Status struct {
	Installed        bool     `json:"installed"`
	Connected        bool     `json:"connected"`
	Hostname         string   `json:"hostname,omitempty"`
	TailscaleIPs     []string `json:"tailscaleIps"`
	AdvertisedRoutes []string `json:"advertisedRoutes"`
	LoginServer      string   `json:"loginServer,omitempty"`
}

// Service wraps the local tailscale CLI.
type Service struct {
	binaryPath string
	run        func(ctx context.Context, name string, args ...string) ([]byte, error)
}

// NewService detects the tailscale binary. When tailscale is not installed
// the service reports Installed=false and mutations fail with a validation
// error.
func NewService() *Service {
	path, _ := exec.LookPath("tailscale")
	return &Service{
		binaryPath: path,
		run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			cmdCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			return exec.CommandContext(cmdCtx, name, args...).CombinedOutput()
		},
	}
}

// newServiceWithRunner is used by tests.
func newServiceWithRunner(binaryPath string, run func(ctx context.Context, name string, args ...string) ([]byte, error)) *Service {
	return &Service{binaryPath: binaryPath, run: run}
}

// Available reports whether the tailscale CLI is installed.
func (s *Service) Available() bool {
	return s != nil && s.binaryPath != ""
}

// Status reads the local Tailscale state.
func (s *Service) Status(ctx context.Context) Status {
	if !s.Available() {
		return Status{TailscaleIPs: []string{}, AdvertisedRoutes: []string{}}
	}
	status := Status{Installed: true, TailscaleIPs: []string{}, AdvertisedRoutes: []string{}}
	if raw, err := s.run(ctx, s.binaryPath, "status", "--json"); err == nil {
		var decoded struct {
			BackendState string `json:"BackendState"`
			Self         struct {
				HostName     string   `json:"HostName"`
				TailscaleIPs []string `json:"TailscaleIPs"`
			} `json:"Self"`
		}
		if json.Unmarshal(raw, &decoded) == nil {
			status.Connected = decoded.BackendState == "Running"
			status.Hostname = decoded.Self.HostName
			if decoded.Self.TailscaleIPs != nil {
				status.TailscaleIPs = decoded.Self.TailscaleIPs
			}
		}
	}
	if raw, err := s.run(ctx, s.binaryPath, "debug", "prefs"); err == nil {
		var prefs struct {
			AdvertiseRoutes []string `json:"AdvertiseRoutes"`
			ControlURL      string   `json:"ControlURL"`
		}
		if json.Unmarshal(raw, &prefs) == nil {
			if prefs.AdvertiseRoutes != nil {
				status.AdvertisedRoutes = prefs.AdvertiseRoutes
			}
			status.LoginServer = prefs.ControlURL
		}
	}
	return status
}

// ValidateRoutes checks a list of CIDR strings for subnet advertisement.
func ValidateRoutes(routes []string) ([]string, error) {
	cleaned := make([]string, 0, len(routes))
	seen := map[string]bool{}
	for _, route := range routes {
		route = strings.TrimSpace(route)
		if route == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(route)
		if err != nil {
			return nil, fmt.Errorf("route %q is not a valid CIDR", route)
		}
		if !prefix.Addr().Is4() {
			return nil, fmt.Errorf("route %q must be an IPv4 CIDR", route)
		}
		normalized := prefix.Masked().String()
		if strings.HasSuffix(normalized, "/0") {
			return nil, fmt.Errorf("route %q is not allowed", route)
		}
		if seen[normalized] {
			continue
		}
		seen[normalized] = true
		cleaned = append(cleaned, normalized)
	}
	if len(cleaned) == 0 {
		return nil, fmt.Errorf("at least one subnet route is required")
	}
	return cleaned, nil
}

// SetAdvertiseRoutes asks the local tailscaled to advertise the given
// subnets. Existing other prefs are preserved because `tailscale set` only
// changes the flag passed on the command line.
func (s *Service) SetAdvertiseRoutes(ctx context.Context, routes []string) error {
	if !s.Available() {
		return fmt.Errorf("tailscale is not installed on this host")
	}
	cleaned, err := ValidateRoutes(routes)
	if err != nil {
		return err
	}
	output, err := s.run(ctx, s.binaryPath, "set", "--advertise-routes="+strings.Join(cleaned, ","))
	if err != nil {
		message := strings.TrimSpace(string(output))
		if message != "" {
			return fmt.Errorf("tailscale set --advertise-routes failed: %w: %s", err, message)
		}
		return fmt.Errorf("tailscale set --advertise-routes failed: %w", err)
	}
	return nil
}
