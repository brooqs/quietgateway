package wireguard

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/brooqs/quietgateway/internal/model"
)

var interfaceNamePattern = regexp.MustCompile(`^[a-zA-Z0-9_]{1,15}$`)

const (
	// DefaultInterfaceName is the managed interface; an existing wg0 or
	// other interface is never touched.
	DefaultInterfaceName = "quietgateway0"
	// MinListenPort and MaxListenPort bound the candidate band for the
	// randomly selected UDP listen port; the effective ephemeral range is
	// subtracted at runtime by ListenPortBand.
	MinListenPort = 20000
	MaxListenPort = 29999
	// DefaultSubnet is the default tunnel network.
	DefaultSubnet = "10.253.0.0/24"
	// DefaultMTU matches the wg-quick default for typical setups.
	DefaultMTU = 1420
	// MinMTU is the IPv6 minimum; smaller values break tunnels.
	MinMTU = 1280
	// MaxMTU keeps the tunnel within common Ethernet frames.
	MaxMTU = 1500
	// ClientConfigKeepalive is the persistent keepalive interval suggested
	// for peers behind NAT.
	ClientConfigKeepalive = 25
)

// DefaultEphemeralPortRange returns the kernel's local (ephemeral) port
// range. The WireGuard listen port must not collide with it, otherwise a
// random outbound socket can claim the port before the interface starts.
func DefaultEphemeralPortRange() (low, high int) {
	low, high = 32768, 60999
	if data, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) == 2 {
			if parsedLow, errLow := strconv.Atoi(fields[0]); errLow == nil {
				if parsedHigh, errHigh := strconv.Atoi(fields[1]); errHigh == nil {
					return parsedLow, parsedHigh
				}
			}
		}
	}
	return low, high
}

// ListenPortBand returns the candidate band for random listen-port
// selection: MinListenPort–MaxListenPort with the kernel's ephemeral port
// range subtracted. A degenerate configuration falls back to a fixed safe
// band.
func ListenPortBand() (low, high int) {
	ephLow, ephHigh := DefaultEphemeralPortRange()
	low, high = MinListenPort, MaxListenPort
	if ephLow <= MaxListenPort && ephHigh >= MinListenPort {
		if ephLow <= MinListenPort {
			low = ephHigh + 1
		}
		if ephHigh >= MaxListenPort {
			high = ephLow - 1
		}
	}
	if high-low < 16 {
		return 10000, 10250
	}
	return low, high
}

// GenerateListenPort picks a random UDP port outside the ephemeral range
// and verifies it is free with a UDP bind test. Ports in reserved are
// skipped (for example ports already allocated to firewall knock rules).
func GenerateListenPort(reserved ...int) (int, error) {
	low, high := ListenPortBand()
	taken := make(map[int]bool, len(reserved))
	for _, port := range reserved {
		if port != 0 {
			taken[port] = true
		}
	}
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
		if err := ValidateListenPort(port); err != nil {
			continue
		}
		conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: port})
		if err != nil {
			continue
		}
		conn.Close()
		return port, nil
	}
	return 0, fmt.Errorf("no free UDP port in band %d-%d", low, high)
}

// ValidateListenPort verifies that a UDP port is usable for WireGuard and
// does not collide with the ephemeral range.
func ValidateListenPort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("listen port must be between 1 and 65535")
	}
	low, high := DefaultEphemeralPortRange()
	if port >= low && port <= high {
		return fmt.Errorf("listen port %d falls inside the ephemeral port range %d-%d; choose a port outside it", port, low, high)
	}
	return nil
}

// ValidateConfig checks a WireGuard server configuration for correctness.
func ValidateConfig(cfg model.WireGuardConfig) error {
	if !interfaceNamePattern.MatchString(cfg.InterfaceName) {
		return fmt.Errorf("interface name must be 1-15 letters, digits, or underscores")
	}
	if strings.EqualFold(cfg.InterfaceName, "lo") {
		return fmt.Errorf("interface name %q is reserved", cfg.InterfaceName)
	}
	if err := ValidateListenPort(cfg.ListenPort); err != nil {
		return err
	}
	if cfg.SubnetCIDR == "" {
		return fmt.Errorf("subnet CIDR is required")
	}
	prefix, err := netip.ParsePrefix(cfg.SubnetCIDR)
	if err != nil {
		return fmt.Errorf("subnet CIDR is invalid: %w", err)
	}
	if !prefix.Addr().Is4() {
		return fmt.Errorf("subnet must be an IPv4 CIDR")
	}
	if prefix.Bits() < 8 || prefix.Bits() > 30 {
		return fmt.Errorf("subnet prefix length must be between /8 and /30")
	}
	if prefix != prefix.Masked() {
		return fmt.Errorf("subnet CIDR must not contain host bits")
	}
	if cfg.MTU < MinMTU || cfg.MTU > MaxMTU {
		return fmt.Errorf("MTU must be between %d and %d", MinMTU, MaxMTU)
	}
	if cfg.DNS != "" && !isValidHostOrIP(cfg.DNS) {
		return fmt.Errorf("DNS must be an IP address or hostname")
	}
	if cfg.EndpointHost != "" && !isValidHostOrIP(cfg.EndpointHost) {
		return fmt.Errorf("endpoint host must be an IP address or hostname")
	}
	if cfg.PublicKey != "" {
		if _, err := DecodePublicKey(cfg.PublicKey); err != nil {
			return err
		}
	}
	seen := make(map[string]bool, len(cfg.AllowedNetworks))
	for _, network := range cfg.AllowedNetworks {
		normalized, err := NormalizeNetwork(network)
		if err != nil {
			return fmt.Errorf("allowed network %q is invalid: %w", network, err)
		}
		if seen[normalized] {
			return fmt.Errorf("allowed network %q is duplicated", network)
		}
		seen[normalized] = true
	}
	return nil
}

// ValidatePeer checks peer metadata and key material.
func ValidatePeer(peer model.WireGuardPeer) error {
	name := strings.TrimSpace(peer.Name)
	if len(name) < 1 || len(name) > 64 {
		return fmt.Errorf("peer name must be 1-64 characters")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("peer name must not contain control characters")
		}
	}
	if len(peer.Note) > 500 {
		return fmt.Errorf("peer note must be at most 500 characters")
	}
	if _, err := DecodePublicKey(peer.PublicKey); err != nil {
		return err
	}
	if peer.Address != "" {
		if net.ParseIP(peer.Address) == nil {
			return fmt.Errorf("peer address %q is not a valid IP address", peer.Address)
		}
	}
	return nil
}

// ServerAddressFromSubnet returns the first usable host address of the
// tunnel subnet, which the server interface takes.
func ServerAddressFromSubnet(subnet string) (string, error) {
	prefix, err := netip.ParsePrefix(subnet)
	if err != nil {
		return "", fmt.Errorf("parse subnet: %w", err)
	}
	prefix = prefix.Masked()
	firstHost, ok := firstHost(prefix)
	if !ok {
		return "", fmt.Errorf("subnet %s has no usable host addresses", subnet)
	}
	return firstHost.String(), nil
}

// AllocatePeerAddress assigns the next free host address inside the
// tunnel subnet, skipping the server address.
func AllocatePeerAddress(subnet string, takenAddresses []string) (string, error) {
	prefix, err := netip.ParsePrefix(subnet)
	if err != nil {
		return "", fmt.Errorf("parse subnet: %w", err)
	}
	prefix = prefix.Masked()
	serverAddr, err := ServerAddressFromSubnet(subnet)
	if err != nil {
		return "", err
	}
	taken := make(map[string]bool, len(takenAddresses)+1)
	taken[serverAddr] = true
	for _, address := range takenAddresses {
		taken[address] = true
	}
	// isReservedAddress reports whether addr is the network or broadcast
	// address of the prefix; neither can be assigned to a host.
	isReserved := func(addr netip.Addr) bool {
		return addr == prefix.Masked().Addr() || isBroadcastAddress(prefix, addr)
	}

	host := prefix.Addr()
	for i := 0; i < 1<<(32-prefix.Bits()) && i <= 1<<20; i++ {
		if i > 0 {
			host = host.Next()
		}
		if !prefix.Contains(host) {
			break
		}
		if isReserved(host) {
			continue
		}
		if taken[host.String()] {
			continue
		}
		return host.String(), nil
	}
	return "", fmt.Errorf("subnet %s has no free addresses", subnet)
}

// NormalizeNetwork validates and canonicalizes an allowed network entry,
// accepting bare IPs as well as CIDRs.
func NormalizeNetwork(network string) (string, error) {
	network = strings.TrimSpace(network)
	if network == "" {
		return "", fmt.Errorf("network is empty")
	}
	if strings.Contains(network, "/") {
		prefix, err := netip.ParsePrefix(network)
		if err != nil {
			return "", err
		}
		return prefix.String(), nil
	}
	addr, err := netip.ParseAddr(network)
	if err != nil {
		return "", err
	}
	return addr.String(), nil
}

// RenderServerConfig produces a wg setconf compatible configuration for
// the server interface. It contains the private key and must never be
// logged or returned by the API.
func RenderServerConfig(cfg model.WireGuardConfig, privateKey string, peers []model.WireGuardPeer) (string, error) {
	if strings.TrimSpace(privateKey) == "" {
		return "", fmt.Errorf("server private key is required")
	}
	var builder strings.Builder
	builder.WriteString("[Interface]\n")
	fmt.Fprintf(&builder, "PrivateKey = %s\n", privateKey)
	fmt.Fprintf(&builder, "ListenPort = %d\n", cfg.ListenPort)
	for _, peer := range peers {
		if !peer.Enabled {
			continue
		}
		builder.WriteString("\n[Peer]\n")
		fmt.Fprintf(&builder, "PublicKey = %s\n", peer.PublicKey)
		fmt.Fprintf(&builder, "AllowedIPs = %s/32\n", peer.Address)
	}
	return builder.String(), nil
}

// RenderClientConfig produces a wg-quick compatible client configuration.
// The client private key is rendered exactly once and is never persisted.
func RenderClientConfig(cfg model.WireGuardConfig, peer model.WireGuardPeer, clientPrivateKey string) (string, error) {
	if cfg.EndpointHost == "" {
		return "", fmt.Errorf("endpoint host must be configured before generating a client config")
	}
	if strings.TrimSpace(clientPrivateKey) == "" {
		return "", fmt.Errorf("client private key is required")
	}
	if cfg.PublicKey == "" {
		return "", fmt.Errorf("server public key is missing; initialize the server key pair first")
	}
	var builder strings.Builder
	builder.WriteString("[Interface]\n")
	fmt.Fprintf(&builder, "PrivateKey = %s\n", clientPrivateKey)
	fmt.Fprintf(&builder, "Address = %s/32\n", peer.Address)
	if cfg.DNS != "" {
		fmt.Fprintf(&builder, "DNS = %s\n", cfg.DNS)
	}
	fmt.Fprintf(&builder, "MTU = %d\n", cfg.MTU)

	builder.WriteString("\n[Peer]\n")
	fmt.Fprintf(&builder, "PublicKey = %s\n", cfg.PublicKey)
	allowed := []string{maskedSubnet(cfg.SubnetCIDR)}
	for _, network := range cfg.AllowedNetworks {
		normalized, err := NormalizeNetwork(network)
		if err != nil {
			return "", fmt.Errorf("allowed network %q is invalid: %w", network, err)
		}
		allowed = append(allowed, normalized)
	}
	fmt.Fprintf(&builder, "AllowedIPs = %s\n", strings.Join(allowed, ", "))
	fmt.Fprintf(&builder, "Endpoint = %s:%d\n", cfg.EndpointHost, cfg.ListenPort)
	fmt.Fprintf(&builder, "PersistentKeepalive = %d\n", ClientConfigKeepalive)
	return builder.String(), nil
}

func maskedSubnet(subnet string) string {
	prefix, err := netip.ParsePrefix(subnet)
	if err != nil {
		return subnet
	}
	return prefix.Masked().String()
}

func firstHost(prefix netip.Prefix) (netip.Addr, bool) {
	host := prefix.Addr()
	network := prefix.Masked().Addr()
	for i := 0; i < 1<<(32-prefix.Bits()) && i <= 1<<20; i++ {
		if i > 0 {
			host = host.Next()
		}
		if !prefix.Contains(host) {
			break
		}
		if host == network || isBroadcastAddress(prefix, host) {
			continue
		}
		return host, true
	}
	return netip.Addr{}, false
}

// isBroadcastAddress reports whether addr is the last (broadcast) address
// of the prefix.
func isBroadcastAddress(prefix netip.Prefix, addr netip.Addr) bool {
	if !addr.Is4() {
		return false
	}
	hostBits := 32 - prefix.Bits()
	if hostBits == 0 {
		return false
	}
	last := prefix.Masked().Addr().As4()
	raw := addr.As4()
	for i := 3; i >= 0 && hostBits > 0; i-- {
		take := hostBits
		if take > 8 {
			take = 8
		}
		last[i] |= byte(0xff >> (8 - take))
		hostBits -= take
	}
	return raw == last
}

func isValidHostOrIP(value string) bool {
	if value == "" || len(value) > 253 {
		return false
	}
	if net.ParseIP(value) != nil {
		return true
	}
	hostnamePattern := regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$`)
	return hostnamePattern.MatchString(value)
}
