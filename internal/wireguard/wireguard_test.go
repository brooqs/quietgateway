package wireguard

import (
	"fmt"
	"strings"
	"testing"

	"github.com/brooqs/quietgateway/internal/model"
)

func TestGeneratePrivateKeyProducesValidKeys(t *testing.T) {
	privateKey, err := GeneratePrivateKey()
	if err != nil {
		t.Fatalf("generate private key: %v", err)
	}
	publicKey, err := PublicKeyFromPrivate(privateKey)
	if err != nil {
		t.Fatalf("derive public key: %v", err)
	}
	if len(privateKey) != 43 {
		t.Fatalf("private key should be 43 base64 chars (32 bytes unpadded), got %d", len(privateKey))
	}
	if _, err := DecodePublicKey(publicKey); err != nil {
		t.Fatalf("public key should decode: %v", err)
	}

	other, err := GeneratePrivateKey()
	if err != nil {
		t.Fatalf("generate second key: %v", err)
	}
	if other == privateKey {
		t.Fatal("two generated private keys must differ")
	}
}

func TestPublicKeyFromPrivateRejectsBadInput(t *testing.T) {
	if _, err := PublicKeyFromPrivate("not-base64!!"); err == nil {
		t.Fatal("expected error for invalid base64")
	}
	if _, err := PublicKeyFromPrivate("AAAA"); err == nil {
		t.Fatal("expected error for short key")
	}
}

func TestValidateConfigAcceptsDefaults(t *testing.T) {
	cfg := model.WireGuardConfig{
		InterfaceName: DefaultInterfaceName,
		ListenPort:    21820,
		SubnetCIDR:    DefaultSubnet,
		MTU:           DefaultMTU,
		PublicKey:     validTestPublicKey(t),
		AllowedNetworks: []string{
			"192.168.1.0/24",
			"fd00::/8",
		},
	}
	if err := ValidateConfig(cfg); err != nil {
		t.Fatalf("defaults should validate: %v", err)
	}
}

func TestValidateConfigRejectsInvalidValues(t *testing.T) {
	base := model.WireGuardConfig{
		InterfaceName: DefaultInterfaceName,
		ListenPort:    21820,
		SubnetCIDR:    DefaultSubnet,
		MTU:           DefaultMTU,
	}
	cases := map[string]func(*model.WireGuardConfig){
		"interface too long": func(c *model.WireGuardConfig) { c.InterfaceName = "way-too-long-interface-name" },
		"interface loopback": func(c *model.WireGuardConfig) { c.InterfaceName = "lo" },
		"port zero":          func(c *model.WireGuardConfig) { c.ListenPort = 0 },
		"ephemeral port":     func(c *model.WireGuardConfig) { c.ListenPort = 45000 },
		"bad subnet":         func(c *model.WireGuardConfig) { c.SubnetCIDR = "not-a-cidr" },
		"ipv6 subnet":        func(c *model.WireGuardConfig) { c.SubnetCIDR = "fd00::/64" },
		"host bits set":      func(c *model.WireGuardConfig) { c.SubnetCIDR = "10.253.0.1/24" },
		"prefix too small":   func(c *model.WireGuardConfig) { c.SubnetCIDR = "10.0.0.0/4" },
		"prefix too large":   func(c *model.WireGuardConfig) { c.SubnetCIDR = "10.253.0.0/32" },
		"mtu too small":      func(c *model.WireGuardConfig) { c.MTU = 1200 },
		"mtu too large":      func(c *model.WireGuardConfig) { c.MTU = 9000 },
		"bad dns":            func(c *model.WireGuardConfig) { c.DNS = "not a host!" },
		"bad endpoint":       func(c *model.WireGuardConfig) { c.EndpointHost = "https://example.com" },
		"bad public key":     func(c *model.WireGuardConfig) { c.PublicKey = "zzz" },
		"duplicate network":  func(c *model.WireGuardConfig) { c.AllowedNetworks = []string{"192.168.1.0/24", "192.168.1.0/24"} },
		"invalid network":    func(c *model.WireGuardConfig) { c.AllowedNetworks = []string{"banana"} },
	}
	for name, mutate := range cases {
		cfg := base
		mutate(&cfg)
		if err := ValidateConfig(cfg); err == nil {
			t.Fatalf("%s: expected validation error", name)
		}
	}
}

func TestValidateListenPortEphemeral(t *testing.T) {
	low, high := DefaultEphemeralPortRange()
	if err := ValidateListenPort((low + high) / 2); err == nil {
		t.Fatal("expected ephemeral range rejection")
	}
	if err := ValidateListenPort(20000); err != nil {
		t.Fatalf("port outside ephemeral range should pass: %v", err)
	}
}

func TestGenerateListenPortOutsideEphemeralRange(t *testing.T) {
	low, high := ListenPortBand()
	ephLow, ephHigh := DefaultEphemeralPortRange()
	if high <= ephHigh && low >= ephLow {
		t.Fatalf("candidate band %d-%d overlaps ephemeral range %d-%d", low, high, ephLow, ephHigh)
	}
	seen := map[int]bool{}
	for i := 0; i < 20; i++ {
		port, err := GenerateListenPort()
		if err != nil {
			t.Fatalf("generate listen port: %v", err)
		}
		if port < low || port > high {
			t.Fatalf("port %d outside band %d-%d", port, low, high)
		}
		if port >= ephLow && port <= ephHigh {
			t.Fatalf("port %d falls inside ephemeral range", port)
		}
		if err := ValidateListenPort(port); err != nil {
			t.Fatalf("generated port rejected: %v", err)
		}
		seen[port] = true
	}
	if len(seen) < 2 {
		t.Fatalf("generated ports should vary, got %v", seen)
	}
	// Reserved ports must be skipped.
	reserved := make([]int, 0, len(seen))
	for port := range seen {
		reserved = append(reserved, port)
	}
	port, err := GenerateListenPort(reserved...)
	if err != nil {
		t.Fatalf("generate with reserved: %v", err)
	}
	if seen[port] {
		t.Fatalf("reserved port %d was returned", port)
	}
}

func TestValidatePeer(t *testing.T) {
	publicKey := validTestPublicKey(t)
	peer := model.WireGuardPeer{Name: "laptop", PublicKey: publicKey, Address: "10.253.0.2"}
	if err := ValidatePeer(peer); err != nil {
		t.Fatalf("valid peer should pass: %v", err)
	}

	if err := ValidatePeer(model.WireGuardPeer{Name: "", PublicKey: publicKey}); err == nil {
		t.Fatal("empty name should fail")
	}
	if err := ValidatePeer(model.WireGuardPeer{Name: strings.Repeat("a", 65), PublicKey: publicKey}); err == nil {
		t.Fatal("long name should fail")
	}
	if err := ValidatePeer(model.WireGuardPeer{Name: "bad\tkey", PublicKey: publicKey}); err == nil {
		t.Fatal("control characters should fail")
	}
	if err := ValidatePeer(model.WireGuardPeer{Name: "ok", PublicKey: "nope"}); err == nil {
		t.Fatal("invalid public key should fail")
	}
	if err := ValidatePeer(model.WireGuardPeer{Name: "ok", PublicKey: publicKey, Address: "999.1.1.1"}); err == nil {
		t.Fatal("invalid address should fail")
	}
}

func TestServerAddressFromSubnet(t *testing.T) {
	address, err := ServerAddressFromSubnet("10.253.0.77/24")
	if err != nil {
		t.Fatalf("server address: %v", err)
	}
	if address != "10.253.0.1" {
		t.Fatalf("expected first host 10.253.0.1, got %s", address)
	}
	if _, err := ServerAddressFromSubnet("10.253.0.9/32"); err == nil {
		t.Fatal("/32 has no usable host, expected error")
	}
}

func TestAllocatePeerAddressSkipsServerAndTaken(t *testing.T) {
	first, err := AllocatePeerAddress(DefaultSubnet, nil)
	if err != nil {
		t.Fatalf("allocate first: %v", err)
	}
	if first != "10.253.0.2" {
		t.Fatalf("expected 10.253.0.2, got %s", first)
	}
	second, err := AllocatePeerAddress(DefaultSubnet, []string{first})
	if err != nil {
		t.Fatalf("allocate second: %v", err)
	}
	if second != "10.253.0.3" {
		t.Fatalf("expected 10.253.0.3, got %s", second)
	}
	// The whole subnet except one address is taken.
	taken := make([]string, 0, 253)
	for i := 2; i <= 253; i++ {
		if i == 200 {
			continue
		}
		taken = append(taken, formatIPv4(10, 253, 0, byte(i)))
	}
	last, err := AllocatePeerAddress(DefaultSubnet, taken)
	if err != nil {
		t.Fatalf("allocate last: %v", err)
	}
	if last != "10.253.0.200" {
		t.Fatalf("expected the only free address 10.253.0.200, got %s", last)
	}
}

func TestRenderServerConfig(t *testing.T) {
	cfg := model.WireGuardConfig{InterfaceName: DefaultInterfaceName, ListenPort: 21820, SubnetCIDR: DefaultSubnet}
	peers := []model.WireGuardPeer{
		{Name: "a", Address: "10.253.0.2", PublicKey: "pub-a", Enabled: true},
		{Name: "b", Address: "10.253.0.3", PublicKey: "pub-b", Enabled: false},
	}
	rendered, err := RenderServerConfig(cfg, "priv-key-abc", peers)
	if err != nil {
		t.Fatalf("render server config: %v", err)
	}
	if !strings.Contains(rendered, "PrivateKey = priv-key-abc") {
		t.Fatal("server config must contain the private key")
	}
	if !strings.Contains(rendered, "ListenPort = 21820") {
		t.Fatal("server config must contain the listen port")
	}
	if !strings.Contains(rendered, "AllowedIPs = 10.253.0.2/32") {
		t.Fatal("enabled peer must be listed")
	}
	if strings.Contains(rendered, "pub-b") {
		t.Fatal("disabled peer must be excluded")
	}
	if _, err := RenderServerConfig(cfg, "  ", peers); err == nil {
		t.Fatal("missing private key must fail")
	}
}

func TestRenderClientConfig(t *testing.T) {
	cfg := model.WireGuardConfig{
		InterfaceName:   DefaultInterfaceName,
		ListenPort:      21820,
		SubnetCIDR:      DefaultSubnet,
		MTU:             DefaultMTU,
		DNS:             "10.253.0.1",
		EndpointHost:    "vpn.example.com",
		PublicKey:       validTestPublicKey(t),
		AllowedNetworks: []string{"192.168.1.0/24", "10.0.0.0/8"},
	}
	peer := model.WireGuardPeer{Name: "laptop", Address: "10.253.0.2", PublicKey: "peer-pub"}
	rendered, err := RenderClientConfig(cfg, peer, "client-private-key")
	if err != nil {
		t.Fatalf("render client config: %v", err)
	}
	expectations := []string{
		"PrivateKey = client-private-key",
		"Address = 10.253.0.2/32",
		"DNS = 10.253.0.1",
		"MTU = 1420",
		"PublicKey = " + cfg.PublicKey,
		"AllowedIPs = 10.253.0.0/24, 192.168.1.0/24, 10.0.0.0/8",
		"Endpoint = vpn.example.com:21820",
		"PersistentKeepalive = 25",
	}
	for _, expected := range expectations {
		if !strings.Contains(rendered, expected) {
			t.Fatalf("client config missing %q:\n%s", expected, rendered)
		}
	}
	if _, err := RenderClientConfig(cfg, peer, ""); err == nil {
		t.Fatal("missing client private key must fail")
	}
	noEndpoint := cfg
	noEndpoint.EndpointHost = ""
	if _, err := RenderClientConfig(noEndpoint, peer, "k"); err == nil {
		t.Fatal("missing endpoint must fail")
	}
}

func TestNormalizeNetwork(t *testing.T) {
	cases := map[string]string{
		"192.168.1.0/24": "192.168.1.0/24",
		" 10.0.0.0/8 ":   "10.0.0.0/8",
		"10.1.2.3":       "10.1.2.3",
		"fd00::/8":       "fd00::/8",
		"10.1.2.3/32":    "10.1.2.3/32",
	}
	for input, expected := range cases {
		got, err := NormalizeNetwork(input)
		if err != nil {
			t.Fatalf("normalize %q: %v", input, err)
		}
		if got != expected {
			t.Fatalf("normalize %q: expected %q, got %q", input, expected, got)
		}
	}
	for _, invalid := range []string{"", "   ", "nope", "10.0.0.0/99"} {
		if _, err := NormalizeNetwork(invalid); err == nil {
			t.Fatalf("expected error for %q", invalid)
		}
	}
}

func TestFakeBackendRecordsCalls(t *testing.T) {
	backend := NewFakeBackend()
	cfg := model.WireGuardConfig{InterfaceName: DefaultInterfaceName, ListenPort: 21820}
	peers := []model.WireGuardPeer{{Name: "a", Address: "10.253.0.2", PublicKey: "pub-a", Enabled: true}}

	if err := backend.Apply(t.Context(), cfg, "key", peers); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if err := backend.Down(t.Context(), cfg); err != nil {
		t.Fatalf("down: %v", err)
	}
	applied, down, lastCfg, lastKey, lastPeers := backend.Snapshot()
	if applied != 1 || down != 1 {
		t.Fatalf("expected 1 apply and 1 down, got %d/%d", applied, down)
	}
	if lastCfg == nil || lastCfg.InterfaceName != cfg.InterfaceName || lastKey != "key" {
		t.Fatal("apply must record the configuration and key")
	}
	if len(lastPeers) != 1 || lastPeers[0].Name != "a" {
		t.Fatal("apply must record the peers")
	}
}

func TestEnabledPeersFiltersDisabled(t *testing.T) {
	peers := []model.WireGuardPeer{
		{Name: "a", Enabled: true},
		{Name: "b", Enabled: false},
		{Name: "c", Enabled: true},
	}
	enabled := enabledPeers(peers)
	if len(enabled) != 2 || enabled[0].Name != "a" || enabled[1].Name != "c" {
		t.Fatal("enabled peers filter is wrong")
	}
}

func validTestPublicKey(t *testing.T) string {
	t.Helper()
	privateKey, err := GeneratePrivateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	publicKey, err := PublicKeyFromPrivate(privateKey)
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}
	return publicKey
}

func formatIPv4(a, b, c, d byte) string {
	return fmt.Sprintf("%d.%d.%d.%d", a, b, c, d)
}
