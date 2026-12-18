// Package firewall manages the nftables ruleset that turns the host into
// a VPN-first private gateway: loopback and established traffic, one
// WireGuard UDP port, SSH behind port knocking in vpn mode, and a
// silent-drop default policy.
//
// The ruleset rendering is a pure function (unit-tested); applying it is
// delegated to an Executor interface so tests never touch the host.
package firewall

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/brooqs/quietgateway/internal/wireguard"
)

// Mode is the host access mode.
type Mode string

const (
	// ModeLocal is the bootstrap/default mode: SSH and the optional
	// WireGuard port are open, HTTP/HTTPS remain available on their interfaces.
	ModeLocal Mode = "local"
	// ModeVPN is the private-gateway mode for Tailscale/Headscale and/or
	// optional WireGuard access: trusted interfaces such as tailscale0 and
	// the LAN stay open, HTTP/HTTPS are not exposed on untrusted interfaces,
	// the WireGuard UDP port is only opened when WireGuard is enabled, and
	// SSH requires a successful knock sequence.
	ModeVPN Mode = "vpn"
	// ModePublic is the classic reverse-proxy mode: HTTP/HTTPS stay open
	// alongside the optional WireGuard port and SSH.
	ModePublic Mode = "public"
)

const (
	// DefaultSSHPort is used when no explicit SSH port is configured.
	DefaultSSHPort = 22
	// MinKnockPort and MaxKnockPort bound the random knock ports; the band
	// sits outside the default kernel ephemeral range (32768-60999).
	MinKnockPort = 20000
	MaxKnockPort = 29999
	// KnockStageTimeout is how long a source address may wait between
	// consecutive knock packets.
	KnockStageTimeout = 10 * time.Second
	// SSHAllowTTL is how long a knocked source address may open SSH
	// connections before it must knock again.
	SSHAllowTTL = time.Hour
	// SecureConfirmWindow is the rollback window for an unconfirmed vpn
	// transition.
	SecureConfirmWindow = 5 * time.Minute
	// TableName is the dedicated nftables table; the tool never edits
	// rules outside it.
	TableName = "quietgateway"
)

// ValidMode reports whether the mode string is known.
func ValidMode(mode string) bool {
	switch Mode(mode) {
	case ModeLocal, ModeVPN, ModePublic:
		return true
	}
	return false
}

// KnockPorts holds the three sequential UDP knock ports.
type KnockPorts [3]int

// Input is everything the ruleset renderer needs.
type Input struct {
	Mode              Mode
	InterfaceName     string // WireGuard interface managed by the module
	WGListenPort      int
	SSHPort           int
	Knock             KnockPorts
	KnockStageTimeout time.Duration
	SSHAllowTTL       time.Duration
	// AllowedSources are trusted CIDRs/IPs (typically the LAN) whose
	// traffic is accepted regardless of the port rules. AllowedInterfaces
	// are trusted interfaces (for example tailscale0 or a LAN bridge)
	// accepted wholesale. Empty lists keep the strict drop posture.
	AllowedSources    []string
	AllowedInterfaces []string
	// NATInterface, when set (typically the WAN uplink such as ppp0),
	// enables a masquerade postrouting chain for traffic originating from
	// the allowed sources — the gateway/NAT mode for lab servers.
	NATInterface string
}

// Validate checks the renderer input.
//
// WireGuard is optional in every mode: Headscale/Tailscale can provide the
// private access path through trusted interfaces (tailscale0). When a
// WireGuard listen port is supplied it must be valid and needs an interface
// name; when it is zero the UDP allow rule is omitted.
func Validate(in Input) error {
	if !ValidMode(string(in.Mode)) {
		return fmt.Errorf("unknown firewall mode %q", in.Mode)
	}
	if in.WGListenPort != 0 {
		if err := wireguard.ValidateListenPort(in.WGListenPort); err != nil {
			return fmt.Errorf("wireguard listen port: %w", err)
		}
		if in.InterfaceName == "" {
			return fmt.Errorf("wireguard interface name is required when wireguard is enabled")
		}
	}
	if in.SSHPort < 1 || in.SSHPort > 65535 {
		return fmt.Errorf("ssh port must be between 1 and 65535")
	}
	if in.Mode == ModeVPN {
		if err := wireguard.ValidateListenPort(in.Knock[0]); err != nil {
			return fmt.Errorf("knock port 1: %w", err)
		}
		seen := map[int]bool{}
		for i, port := range in.Knock {
			if port < MinKnockPort || port > MaxKnockPort {
				return fmt.Errorf("knock port %d must be between %d and %d", i+1, MinKnockPort, MaxKnockPort)
			}
			if seen[port] {
				return fmt.Errorf("knock ports must be distinct")
			}
			seen[port] = true
		}
		if in.KnockStageTimeout <= 0 {
			return fmt.Errorf("knock stage timeout must be positive")
		}
		if in.SSHAllowTTL <= 0 {
			return fmt.Errorf("ssh allow ttl must be positive")
		}
	}
	for _, source := range in.AllowedSources {
		if err := validateAllowSource(source); err != nil {
			return fmt.Errorf("allowed source %q: %w", source, err)
		}
	}
	for _, iface := range in.AllowedInterfaces {
		if iface == "" || iface == "lo" || len(iface) > 15 || strings.ContainsAny(iface, "/ \t\"") {
			return fmt.Errorf("allowed interface %q is invalid", iface)
		}
	}
	if in.NATInterface != "" {
		if in.NATInterface == "lo" || len(in.NATInterface) > 15 || strings.ContainsAny(in.NATInterface, "/ \t\"") {
			return fmt.Errorf("nat interface %q is invalid", in.NATInterface)
		}
		if len(in.AllowedSources) == 0 {
			return fmt.Errorf("nat interface requires at least one allowed source network")
		}
	}
	return nil
}

// validateAllowSource accepts IPv4/IPv6 CIDRs and bare addresses.
func validateAllowSource(source string) error {
	if strings.Contains(source, "/") {
		_, err := netip.ParsePrefix(source)
		return err
	}
	_, err := netip.ParseAddr(source)
	return err
}

// normalizeAllowSource canonicalizes a CIDR or bare address into its
// ruleset form and reports the address family (ip or ip6). Bare IPv4
// addresses become /32, IPv6 become /128.
func normalizeAllowSource(source string) (family, canonical string, err error) {
	source = strings.TrimSpace(source)
	if strings.Contains(source, "/") {
		prefix, parseErr := netip.ParsePrefix(source)
		if parseErr != nil {
			return "", "", parseErr
		}
		if prefix.Addr().Is4() {
			return "ip", prefix.Masked().String(), nil
		}
		return "ip6", prefix.Masked().String(), nil
	}
	addr, parseErr := netip.ParseAddr(source)
	if parseErr != nil {
		return "", "", parseErr
	}
	if addr.Is4() {
		return "ip", addr.String() + "/32", nil
	}
	return "ip6", addr.String() + "/128", nil
}

// GenerateKnockPorts picks three distinct random ports inside the
// non-ephemeral band, excluding the given reserved ports.
func GenerateKnockPorts(exclude ...int) (KnockPorts, error) {
	low, high := nonEphemeralBand()
	reserved := map[int]bool{}
	for _, port := range exclude {
		if port != 0 {
			reserved[port] = true
		}
	}
	ports := KnockPorts{}
	for i := 0; i < 3; i++ {
		port, err := randomPort(low, high, reserved)
		if err != nil {
			return KnockPorts{}, err
		}
		ports[i] = port
		reserved[port] = true
	}
	return ports, nil
}

// nonEphemeralBand returns a safe band outside the kernel ephemeral port
// range, intersected with the supported knock band.
func nonEphemeralBand() (low, high int) {
	ephLow, ephHigh := wireguard.DefaultEphemeralPortRange()
	low, high = MinKnockPort, MaxKnockPort
	// Shrink the band away from the ephemeral range when they touch.
	if ephLow <= MaxKnockPort && ephHigh >= MinKnockPort {
		if ephLow <= MinKnockPort {
			low = ephHigh + 1
		}
		if ephHigh >= MaxKnockPort {
			high = ephLow - 1
		}
	}
	if high-low < 16 {
		// Degenerate configuration; fall back to a fixed safe band.
		return 10000, 10250
	}
	return low, high
}

func randomPort(low, high int, taken map[int]bool) (int, error) {
	span := high - low + 1
	for attempt := 0; attempt < 512; attempt++ {
		var b [4]byte
		if _, err := rand.Read(b[:]); err != nil {
			return 0, fmt.Errorf("read random bytes: %w", err)
		}
		port := low + int(binary.BigEndian.Uint32(b[:])%uint32(span))
		if port < low || port > high || taken[port] {
			continue
		}
		return port, nil
	}
	return 0, fmt.Errorf("no free knock port in band %d-%d", low, high)
}

// RenderRuleset produces a complete nftables ruleset for the dedicated
// table. Applying it is atomic: the file first re-creates the table, then
// defines it, so a failure leaves the previous ruleset untouched.
func RenderRuleset(in Input) (string, error) {
	if err := Validate(in); err != nil {
		return "", err
	}
	stage := in.KnockStageTimeout
	allow := in.SSHAllowTTL
	var b strings.Builder

	b.WriteString("#!/usr/sbin/nft -f\n")
	b.WriteString("# Managed by quietgateway — manual edits are overwritten.\n")
	b.WriteString("add table inet " + TableName + "\n")
	b.WriteString("delete table inet " + TableName + "\n")
	b.WriteString("table inet " + TableName + " {\n")

	// Knock sets are only defined in vpn mode; bootstrap keeps the table
	// shape stable so mode switches never need structural surgery.
	for _, suffix := range []string{"v4", "v6"} {
		addr := "ipv4_addr"
		if suffix == "v6" {
			addr = "ipv6_addr"
		}
		fmt.Fprintf(&b, "    set knock_stage1_%s { type %s; flags timeout; timeout %ds; }\n", suffix, addr, int(stage.Seconds()))
		fmt.Fprintf(&b, "    set knock_stage2_%s { type %s; flags timeout; timeout %ds; }\n", suffix, addr, int(stage.Seconds()))
		fmt.Fprintf(&b, "    set ssh_allow_%s { type %s; flags timeout; timeout %ds; }\n", suffix, addr, int(allow.Seconds()))
	}

	b.WriteString("    chain input {\n")
	b.WriteString("        type filter hook input priority filter; policy drop;\n")
	b.WriteString("        iifname \"lo\" accept\n")
	b.WriteString("        ct state invalid drop\n")
	b.WriteString("        ct state established,related accept\n")
	// IPv6 neighbor discovery and control messages must never be dropped.
	b.WriteString("        ip6 nexthdr icmpv6 icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n")
	// Trusted interfaces (LAN bridge, tailscale0, ...) are accepted
	// wholesale: they are inside the trust boundary.
	for _, iface := range in.AllowedInterfaces {
		fmt.Fprintf(&b, "        iifname %q accept\n", iface)
	}
	// The WireGuard allow rule appears only when the VPN server is
	// configured; bootstrap protects the host before that point.
	if in.WGListenPort > 0 {
		fmt.Fprintf(&b, "        udp dport %d accept\n", in.WGListenPort)
	}

	switch in.Mode {
	case ModeVPN:
		writeKnockRules(&b, in)
		fmt.Fprintf(&b, "        ip saddr @ssh_allow_v4 tcp dport %d accept\n", in.SSHPort)
		fmt.Fprintf(&b, "        ip6 saddr @ssh_allow_v6 tcp dport %d accept\n", in.SSHPort)
	default:
		fmt.Fprintf(&b, "        tcp dport %d accept\n", in.SSHPort)
		b.WriteString("        tcp dport 80 accept\n")
		b.WriteString("        tcp dport 443 accept\n")
	}

	b.WriteString("    }\n")
	b.WriteString("    chain forward {\n")
	b.WriteString("        type filter hook forward priority filter; policy drop;\n")
	b.WriteString("        ct state established,related accept\n")
	// Forwarded IPv6 errors keep path MTU discovery working for LAN hosts.
	b.WriteString("        meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept\n")
	// Gateway semantics: trusted interfaces may originate new forwarded
	// connections (LAN -> internet); new connections arriving from
	// untrusted interfaces (the WAN uplink, e.g. ppp0) stay dropped.
	for _, iface := range in.AllowedInterfaces {
		fmt.Fprintf(&b, "        iifname %q accept\n", iface)
	}
	b.WriteString("    }\n")

	// NAT masquerade for the WAN uplink: only rendered when a NAT
	// interface is configured, and only for the trusted source networks.
	if in.NATInterface != "" && len(in.AllowedSources) > 0 {
		b.WriteString("    chain postrouting {\n")
		b.WriteString("        type nat hook postrouting priority srcnat; policy accept;\n")
		for _, source := range in.AllowedSources {
			family, canonical, err := normalizeAllowSource(source)
			if err != nil {
				return "", fmt.Errorf("allowed source %q: %w", source, err)
			}
			fmt.Fprintf(&b, "        %s saddr %s oifname %q masquerade\n", family, canonical, in.NATInterface)
		}
		b.WriteString("    }\n")
	}
	b.WriteString("}\n")
	return b.String(), nil
}

// writeKnockRules emits the three-stage knock sequence. Each stage only
// advances when the previous stage set contains the source address; the
// first stage is rate-limited against flooding.
func writeKnockRules(b *strings.Builder, in Input) {
	p1, p2, p3 := in.Knock[0], in.Knock[1], in.Knock[2]
	stage := int(in.KnockStageTimeout.Seconds())
	fmt.Fprintf(b, "        udp dport %d limit rate 30/minute add @knock_stage1_v4 { ip saddr timeout %ds }\n", p1, stage)
	fmt.Fprintf(b, "        udp dport %d limit rate 30/minute add @knock_stage1_v6 { ip6 saddr timeout %ds }\n", p1, stage)
	fmt.Fprintf(b, "        udp dport %d ip saddr @knock_stage1_v4 update @knock_stage2_v4 { ip saddr timeout %ds }\n", p2, stage)
	fmt.Fprintf(b, "        udp dport %d ip6 saddr @knock_stage1_v6 update @knock_stage2_v6 { ip6 saddr timeout %ds }\n", p2, stage)
	fmt.Fprintf(b, "        udp dport %d ip saddr @knock_stage2_v4 update @ssh_allow_v4 { ip saddr timeout %ds }\n", p3, int(in.SSHAllowTTL.Seconds()))
	fmt.Fprintf(b, "        udp dport %d ip6 saddr @knock_stage2_v6 update @ssh_allow_v6 { ip6 saddr timeout %ds }\n", p3, int(in.SSHAllowTTL.Seconds()))
}

// FlushSSHSetsSnippet returns the ruleset snippet clearing the knock
// granted SSH allow sets.
func FlushSSHSetsSnippet() string {
	return "flush set inet " + TableName + " ssh_allow_v4\n" +
		"flush set inet " + TableName + " ssh_allow_v6\n"
}

// DeleteTableSnippet returns the snippet removing the managed table.
func DeleteTableSnippet() string {
	return "add table inet " + TableName + "\ndelete table inet " + TableName + "\n"
}

// QuotePort is a convenience for CLI messages.
func QuotePort(port int) string {
	return strconv.Itoa(port)
}
