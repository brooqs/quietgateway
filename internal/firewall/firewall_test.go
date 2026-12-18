package firewall

import (
	"strings"
	"testing"
)

func baseInput() Input {
	return Input{
		Mode:              ModeLocal,
		InterfaceName:     "quietgateway0",
		WGListenPort:      21820,
		SSHPort:           22,
		KnockStageTimeout: KnockStageTimeout,
		SSHAllowTTL:       SSHAllowTTL,
	}
}

func TestRenderRulesetLocal(t *testing.T) {
	rendered, err := RenderRuleset(baseInput())
	if err != nil {
		t.Fatalf("render local: %v", err)
	}
	for _, expected := range []string{
		"add table inet quietgateway",
		"delete table inet quietgateway",
		"policy drop;",
		"iifname \"lo\" accept",
		"ct state established,related accept",
		"icmpv6 type { destination-unreachable",
		"udp dport 21820 accept",
		"tcp dport 22 accept",
		"tcp dport 80 accept",
		"tcp dport 443 accept",
	} {
		if !strings.Contains(rendered, expected) {
			t.Fatalf("local ruleset missing %q:\n%s", expected, rendered)
		}
	}
	if strings.Contains(rendered, "@ssh_allow_v4") {
		t.Fatal("local ruleset must not contain knock rules")
	}
}

func TestRenderRulesetBootstrapWithoutWireGuard(t *testing.T) {
	in := baseInput()
	in.WGListenPort = 0
	in.InterfaceName = ""
	rendered, err := RenderRuleset(in)
	if err != nil {
		t.Fatalf("bootstrap without wireguard must render: %v", err)
	}
	if strings.Contains(rendered, "udp dport") {
		t.Fatal("no wireguard rule expected before wireguard is configured")
	}
	for _, expected := range []string{"tcp dport 22 accept", "tcp dport 80 accept", "tcp dport 443 accept", "policy drop;"} {
		if !strings.Contains(rendered, expected) {
			t.Fatalf("bootstrap ruleset missing %q", expected)
		}
	}
	if err := Validate(in); err != nil {
		t.Fatalf("bootstrap without wireguard must validate: %v", err)
	}
}

func TestRenderRulesetNATGateway(t *testing.T) {
	in := baseInput()
	in.AllowedSources = []string{"172.16.128.0/24", "fd00::/8"}
	in.AllowedInterfaces = []string{"ens18", "tailscale0"}
	in.NATInterface = "ppp0"
	rendered, err := RenderRuleset(in)
	if err != nil {
		t.Fatalf("render nat gateway: %v", err)
	}
	for _, expected := range []string{
		"iifname \"ens18\" accept",
		"iifname \"tailscale0\" accept",
		"chain postrouting {",
		"type nat hook postrouting priority srcnat; policy accept;",
		"ip saddr 172.16.128.0/24 oifname \"ppp0\" masquerade",
		"ip6 saddr fd00::/8 oifname \"ppp0\" masquerade",
	} {
		if !strings.Contains(rendered, expected) {
			t.Fatalf("nat ruleset missing %q:\n%s", expected, rendered)
		}
	}
	if strings.Contains(rendered, "[redacted") || strings.Contains(rendered, "172.16.128.0/24/32") {
		t.Fatal("unexpected normalization artifacts")
	}
}

func TestValidateNATRequiresSources(t *testing.T) {
	in := baseInput()
	in.NATInterface = "ppp0"
	if err := Validate(in); err == nil {
		t.Fatal("nat without allowed sources must fail")
	}
	in.AllowedSources = []string{"not-a-cidr"}
	if err := Validate(in); err == nil {
		t.Fatal("invalid allowed source must fail")
	}
	in.AllowedSources = []string{"172.16.128.0/24"}
	if err := Validate(in); err != nil {
		t.Fatalf("valid nat input rejected: %v", err)
	}
	if err := Validate(Input{Mode: ModeVPN, InterfaceName: "quietgateway0", WGListenPort: 21820, SSHPort: 22, Knock: KnockPorts{21001, 21002, 21003}, AllowedInterfaces: []string{"lo"}}); err == nil {
		t.Fatal("lo must not be an allowed interface")
	}
}

func TestRenderRulesetVPNUsesKnockAndDropsHTTP(t *testing.T) {
	in := baseInput()
	in.Mode = ModeVPN
	in.Knock = KnockPorts{21001, 21002, 21003}
	rendered, err := RenderRuleset(in)
	if err != nil {
		t.Fatalf("render vpn: %v", err)
	}
	for _, expected := range []string{
		"set knock_stage1_v4 { type ipv4_addr; flags timeout; timeout 10s; }",
		"set ssh_allow_v6 { type ipv6_addr; flags timeout; timeout 3600s; }",
		"udp dport 21001 limit rate 30/minute add @knock_stage1_v4 { ip saddr timeout 10s }",
		"udp dport 21002 ip6 saddr @knock_stage1_v6 update @knock_stage2_v6 { ip6 saddr timeout 10s }",
		"udp dport 21003 ip saddr @knock_stage2_v4 update @ssh_allow_v4 { ip saddr timeout 3600s }",
		"ip saddr @ssh_allow_v4 tcp dport 22 accept",
		"ip6 saddr @ssh_allow_v6 tcp dport 22 accept",
	} {
		if !strings.Contains(rendered, expected) {
			t.Fatalf("vpn ruleset missing %q:\n%s", expected, rendered)
		}
	}
	if strings.Contains(rendered, "tcp dport 80 accept") || strings.Contains(rendered, "tcp dport 443 accept") {
		t.Fatal("vpn ruleset must not open HTTP/HTTPS")
	}
	if strings.Contains(rendered, "\n        tcp dport 22 accept") {
		t.Fatal("vpn ruleset must not allow unconditional SSH")
	}
}

func TestRenderRulesetVPNWithoutWireGuardUsesTrustedTailnet(t *testing.T) {
	in := baseInput()
	in.Mode = ModeVPN
	in.InterfaceName = ""
	in.WGListenPort = 0
	in.Knock = KnockPorts{21001, 21002, 21003}
	in.AllowedInterfaces = []string{"tailscale0"}
	rendered, err := RenderRuleset(in)
	if err != nil {
		t.Fatalf("vpn without wireguard must render: %v", err)
	}
	if !strings.Contains(rendered, "iifname \"tailscale0\" accept") {
		t.Fatalf("private mode must accept trusted tailnet interface:\n%s", rendered)
	}
	if strings.Contains(rendered, "udp dport 21820 accept") || strings.Contains(rendered, "udp dport 0 accept") {
		t.Fatalf("wireguard udp port must be omitted when disabled:\n%s", rendered)
	}
	if strings.Contains(rendered, "tcp dport 80 accept") || strings.Contains(rendered, "tcp dport 443 accept") {
		t.Fatal("private mode must not expose HTTP/HTTPS to untrusted interfaces")
	}
	if !strings.Contains(rendered, "udp dport 21001 limit rate 30/minute add @knock_stage1_v4") {
		t.Fatal("private mode must keep port knocking active")
	}
}

func TestValidateInputRejectsBadValues(t *testing.T) {
	cases := map[string]func(*Input){
		"unknown mode":     func(i *Input) { i.Mode = "stealth" },
		"bad wg port":      func(i *Input) { i.WGListenPort = 45000 },
		"bad ssh port":     func(i *Input) { i.SSHPort = 0 },
		"ephemeral knock":  func(i *Input) { i.Mode = ModeVPN; i.Knock = KnockPorts{45000, 21002, 21003} },
		"duplicate knock":  func(i *Input) { i.Mode = ModeVPN; i.Knock = KnockPorts{21001, 21001, 21003} },
		"knock out band":   func(i *Input) { i.Mode = ModeVPN; i.Knock = KnockPorts{22, 21002, 21003} },
		"zero stage timer": func(i *Input) { i.Mode = ModeVPN; i.Knock = KnockPorts{21001, 21002, 21003}; i.KnockStageTimeout = 0 },
		"vpn needs interface": func(i *Input) {
			i.Mode = ModeVPN
			i.Knock = KnockPorts{21001, 21002, 21003}
			i.InterfaceName = ""
		},
	}
	base := baseInput()
	for name, mutate := range cases {
		in := base
		mutate(&in)
		if err := Validate(in); err == nil {
			t.Fatalf("%s: expected validation error", name)
		}
	}
}

func TestGenerateKnockPortsDistinctAndInBand(t *testing.T) {
	ports, err := GenerateKnockPorts(21820)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	seen := map[int]bool{}
	for _, port := range ports {
		if port < MinKnockPort || port > MaxKnockPort {
			t.Fatalf("port %d outside band", port)
		}
		if seen[port] {
			t.Fatalf("duplicate port %d", port)
		}
		if port == 21820 {
			t.Fatal("knock port collides with wireguard port")
		}
		seen[port] = true
	}
}

func TestFlushAndDeleteSnippets(t *testing.T) {
	flush := FlushSSHSetsSnippet()
	if !strings.Contains(flush, "flush set inet quietgateway ssh_allow_v4") ||
		!strings.Contains(flush, "flush set inet quietgateway ssh_allow_v6") {
		t.Fatalf("unexpected flush snippet: %s", flush)
	}
	if !strings.Contains(DeleteTableSnippet(), "delete table inet quietgateway") {
		t.Fatal("unexpected delete snippet")
	}
}

func TestQuotePort(t *testing.T) {
	if QuotePort(22) != "22" {
		t.Fatal("QuotePort broken")
	}
}
