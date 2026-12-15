package server

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

func parseTrustedProxies(values []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		prefix, err := parseTrustedProxy(value)
		if err != nil {
			return nil, err
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

func parseTrustedProxy(value string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix.Masked(), nil
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid trusted proxy %q: %w", value, err)
	}
	address = address.WithZone("").Unmap()
	return netip.PrefixFrom(address, address.BitLen()), nil
}

func clientAddress(remoteAddress, forwardedFor string, trustedProxies []netip.Prefix) string {
	peer := remoteIP(remoteAddress)
	if !peer.IsValid() || len(trustedProxies) == 0 || !addressIsTrusted(peer, trustedProxies) {
		return peer.String()
	}

	addresses := make([]netip.Addr, 0)
	for _, value := range strings.Split(forwardedFor, ",") {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		address, err := netip.ParseAddr(value)
		if err != nil {
			continue
		}
		addresses = append(addresses, address.WithZone("").Unmap())
	}
	if len(addresses) == 0 {
		return peer.String()
	}

	for index := len(addresses) - 1; index >= 0; index-- {
		if !addressIsTrusted(addresses[index], trustedProxies) {
			return addresses[index].String()
		}
	}
	return addresses[0].String()
}

func remoteIP(remoteAddress string) netip.Addr {
	host, _, err := net.SplitHostPort(remoteAddress)
	if err != nil {
		host = strings.TrimSpace(remoteAddress)
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return address.WithZone("").Unmap()
}

func normalizeLoginEmail(value string) (string, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || len(value) > 254 || strings.Count(value, "@") != 1 {
		return "", false
	}
	if strings.ContainsAny(value, " \t\r\n\x00") {
		return "", false
	}
	parts := strings.SplitN(value, "@", 2)
	if parts[0] == "" || parts[1] == "" {
		return "", false
	}
	return value, true
}

func addressIsTrusted(address netip.Addr, trustedProxies []netip.Prefix) bool {
	if !address.IsValid() {
		return false
	}
	address = address.WithZone("").Unmap()
	for _, prefix := range trustedProxies {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}
