package mesh

import (
	"context"
	"strings"
	"testing"
)

func TestValidateRoutes(t *testing.T) {
	routes, err := ValidateRoutes([]string{" 172.16.128.0/24 ", "172.16.128.9/24", "10.1.0.0/16"})
	if err != nil {
		t.Fatalf("valid routes rejected: %v", err)
	}
	if len(routes) != 2 || routes[0] != "172.16.128.0/24" || routes[1] != "10.1.0.0/16" {
		t.Fatalf("unexpected normalized routes: %v", routes)
	}
	for _, bad := range []string{"not-a-cidr", "fd00::/64", "0.0.0.0/0", "::/0"} {
		if _, err := ValidateRoutes([]string{bad}); err == nil {
			t.Fatalf("route %q must be rejected", bad)
		}
	}
	if _, err := ValidateRoutes(nil); err == nil {
		t.Fatal("empty route list must be rejected")
	}
}

func TestStatusParsesTailscaleOutput(t *testing.T) {
	svc := newServiceWithRunner("/usr/bin/tailscale", func(ctx context.Context, name string, args ...string) ([]byte, error) {
		switch {
		case len(args) == 2 && args[0] == "status":
			return []byte(`{"BackendState":"Running","Self":{"HostName":"gateway","TailscaleIPs":["100.64.0.4"]}}`), nil
		case len(args) == 2 && args[0] == "debug" && args[1] == "prefs":
			return []byte(`{"AdvertiseRoutes":["172.16.128.0/24"],"ControlURL":"https://s.dhy.tr"}`), nil
		}
		return nil, nil
	})
	status := svc.Status(context.Background())
	if !status.Installed || !status.Connected || status.Hostname != "gateway" {
		t.Fatalf("unexpected status: %+v", status)
	}
	if len(status.TailscaleIPs) != 1 || status.TailscaleIPs[0] != "100.64.0.4" {
		t.Fatalf("unexpected IPs: %+v", status.TailscaleIPs)
	}
	if len(status.AdvertisedRoutes) != 1 || status.AdvertisedRoutes[0] != "172.16.128.0/24" {
		t.Fatalf("unexpected routes: %+v", status.AdvertisedRoutes)
	}
	if status.LoginServer != "https://s.dhy.tr" {
		t.Fatalf("unexpected login server: %q", status.LoginServer)
	}
}

func TestSetAdvertiseRoutesCallsTailscaleSet(t *testing.T) {
	var called string
	svc := newServiceWithRunner("/usr/bin/tailscale", func(ctx context.Context, name string, args ...string) ([]byte, error) {
		called = strings.Join(append([]string{name}, args...), " ")
		return nil, nil
	})
	if err := svc.SetAdvertiseRoutes(context.Background(), []string{"172.16.128.0/24"}); err != nil {
		t.Fatalf("set routes: %v", err)
	}
	if called != "/usr/bin/tailscale set --advertise-routes=172.16.128.0/24" {
		t.Fatalf("unexpected command: %q", called)
	}

	unavailable := &Service{}
	if err := unavailable.SetAdvertiseRoutes(context.Background(), []string{"172.16.128.0/24"}); err == nil {
		t.Fatal("missing tailscale binary must fail")
	}
}
