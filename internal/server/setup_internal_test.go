package server

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/brooqs/quietgateway/internal/firewall"
)

func syntheticSetupPreflight() setupPreflightResponse {
	return setupPreflightResponse{
		DefaultInterface:  "ppp0",
		DefaultInterfaces: []string{"ppp0"},
		Firewall: setupFirewallInfo{
			Supported:         true,
			Mode:              "local",
			AllowedNetworks:   []string{"172.16.128.0/24"},
			AllowedInterfaces: []string{"ens18", "tailscale0"},
		},
		Tailscale: setupTailscaleInfo{Installed: true, Connected: true},
		WAN:       setupWANInfo{Supported: true, Enabled: true, Interface: "ppp0"},
		Headscale: setupHeadscaleInfo{Configured: true, APIURL: "http://100.64.0.6:8443", LoginServer: "https://s.dhy.tr"},
		Warnings:  []setupWarning{},
	}
}

func hasSetupWarning(warnings []setupWarning, code, severity string) bool {
	for _, warning := range warnings {
		if warning.Code == code && warning.Severity == severity {
			return true
		}
	}
	return false
}

func TestSetupSafetyWarningsProtectAdminPath(t *testing.T) {
	base := setupRequest{
		Profile:      "lab-cgnat",
		AdminAccess:  "lan",
		MeshPlan:     "none",
		FirewallMode: string(firewall.ModeVPN),
	}
	preflight := syntheticSetupPreflight()

	cases := []struct {
		name      string
		mutate    func(*setupRequest, *setupPreflightResponse)
		wantCode  string
		wantError bool
	}{
		{
			name: "lan with trusted LAN interface is safe",
			mutate: func(r *setupRequest, _ *setupPreflightResponse) {
				r.AllowedNetworks = []string{"172.16.128.0/24"}
				r.AllowedInterfaces = []string{"ens18", "tailscale0"}
			},
			wantCode: "private_firewall_confirm",
		},
		{
			name: "lan with only tailscale trusted is blocked",
			mutate: func(r *setupRequest, _ *setupPreflightResponse) {
				r.AllowedNetworks = []string{"172.16.128.0/24"}
				r.AllowedInterfaces = []string{"tailscale0"}
			},
			wantCode:  "admin_lockout_risk",
			wantError: true,
		},
		{
			name: "tailnet without trusted tailscale0 is blocked",
			mutate: func(r *setupRequest, _ *setupPreflightResponse) {
				r.AdminAccess = "tailnet"
				r.AllowedNetworks = []string{"172.16.128.0/24"}
				r.AllowedInterfaces = []string{"ens18"}
			},
			wantCode:  "admin_lockout_risk",
			wantError: true,
		},
		{
			name: "tailnet not connected is blocked",
			mutate: func(r *setupRequest, p *setupPreflightResponse) {
				r.AdminAccess = "tailnet"
				p.Tailscale.Connected = false
				r.AllowedInterfaces = []string{"tailscale0"}
			},
			wantCode:  "admin_lockout_risk",
			wantError: true,
		},
		{
			name: "public https admin path is blocked in vpn mode",
			mutate: func(r *setupRequest, _ *setupPreflightResponse) {
				r.AdminAccess = "public-https"
			},
			wantCode:  "admin_lockout_risk",
			wantError: true,
		},
		{
			name: "tailnet with trusted tailscale0 is safe",
			mutate: func(r *setupRequest, _ *setupPreflightResponse) {
				r.AdminAccess = "tailnet"
				r.AllowedInterfaces = []string{"tailscale0"}
			},
			wantCode: "private_firewall_confirm",
		},
		{
			name: "existing allowances are used when none are supplied",
			mutate: func(r *setupRequest, p *setupPreflightResponse) {
				r.AdminAccess = "tailnet"
				p.Firewall.AllowedInterfaces = []string{"tailscale0"}
			},
			wantCode: "private_firewall_confirm",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := base
			pre := preflight
			tc.mutate(&request, &pre)
			warnings := setupSafetyWarnings(request, pre)
			found := false
			for _, warning := range warnings {
				if warning.Code == tc.wantCode && (warning.Severity == "error") == tc.wantError {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected warning %s (error=%v), got %+v", tc.wantCode, tc.wantError, warnings)
			}
		})
	}
}

func TestSetupSafetyWarningsRejectWANAndInvalidInputs(t *testing.T) {
	preflight := syntheticSetupPreflight()
	request := setupRequest{
		Profile:           "manual",
		AdminAccess:       "lan",
		MeshPlan:          "none",
		FirewallMode:      "keep",
		AllowedInterfaces: []string{"ppp0"},
	}
	warnings := setupSafetyWarnings(request, preflight)
	if !hasSetupWarning(warnings, "wan_in_trusted_interfaces", "error") {
		t.Fatalf("WAN trusted interface must be an error: %+v", warnings)
	}

	request.AllowedInterfaces = []string{"ens18"}
	request.AllowedNetworks = []string{"not-a-cidr"}
	warnings = setupSafetyWarnings(request, preflight)
	if !hasSetupWarning(warnings, "invalid_firewall_allowances", "error") {
		t.Fatalf("invalid CIDR must be an error: %+v", warnings)
	}

	request.AllowedNetworks = nil
	request.ACMEEmail = "not-an-email"
	warnings = setupSafetyWarnings(request, preflight)
	if !hasSetupWarning(warnings, "invalid_acme_email", "error") {
		t.Fatalf("invalid ACME email must be an error: %+v", warnings)
	}

	request.ACMEEmail = ""
	request.MeshPlan = "existing-headscale"
	request.HeadscaleAPIKey = ""
	preflight.Headscale.Configured = false
	warnings = setupSafetyWarnings(request, preflight)
	if !hasSetupWarning(warnings, "headscale_missing_credentials", "error") {
		t.Fatalf("missing Headscale credentials must be an error: %+v", warnings)
	}
}

func TestBuildSetupPlanBlocksUnsafeActions(t *testing.T) {
	preflight := syntheticSetupPreflight()
	request := setupRequest{
		Profile:           "lab-cgnat",
		AdminAccess:       "lan",
		MeshPlan:          "none",
		FirewallMode:      string(firewall.ModeVPN),
		AllowedNetworks:   []string{"172.16.128.0/24"},
		AllowedInterfaces: []string{"tailscale0"},
	}
	var srv Server
	plan := srv.buildSetupPlan(request, preflight)
	blocked := false
	for _, action := range plan.Actions {
		if action.ID == "firewall_mode" && action.Status == "blocked" {
			blocked = true
		}
	}
	if !blocked {
		t.Fatalf("unsafe firewall mode must be blocked in plan: %+v", plan.Actions)
	}
	if warning, ok := setupBlockingWarning(plan.Warnings); !ok || warning.Code != "admin_lockout_risk" {
		t.Fatalf("expected admin lockout to block apply, got %+v", plan.Warnings)
	}
}

func TestSetupHelpers(t *testing.T) {
	if got := classifySetupNetwork(netip.MustParseAddr("100.85.142.121")); got != "cgnat" {
		t.Fatalf("100.64/10 should be cgnat, got %q", got)
	}
	if got := classifySetupNetwork(netip.MustParseAddr("203.0.113.10")); got != "public" {
		t.Fatalf("public address misclassified: %q", got)
	}
	if got := classifySetupNetwork(netip.MustParseAddr("172.16.128.10")); got != "private" {
		t.Fatalf("RFC1918 address misclassified: %q", got)
	}
	if !setupAllowancesEqual([]string{"b", "a"}, []string{"tailscale0", "ens18"}, "ppp0", []string{"a", "b"}, []string{"ens18", "tailscale0"}, " ppp0 ") {
		t.Fatal("allowance comparison should ignore order and whitespace around NAT")
	}
	if setupAllowancesEqual([]string{"a"}, []string{"ens18"}, "ppp0", []string{"a"}, []string{"tailscale0"}, "ppp0") {
		t.Fatal("different interfaces must not compare equal")
	}
	if !strings.Contains(setupAllowanceSummary([]string{"172.16.128.0/24"}, []string{"ens18"}, "ppp0"), "nat: ppp0") {
		t.Fatal("allowance summary missing NAT interface")
	}
}
