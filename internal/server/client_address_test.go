package server

import "testing"

func TestClientAddressIgnoresForwardingHeaderFromUntrustedPeer(t *testing.T) {
	trusted, err := parseTrustedProxies([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatalf("parse trusted proxies: %v", err)
	}
	address := clientAddress("203.0.113.10:1234", "198.51.100.25", trusted)
	if address != "203.0.113.10" {
		t.Fatalf("expected peer address, got %q", address)
	}
}

func TestClientAddressUsesForwardingHeaderFromTrustedPeer(t *testing.T) {
	trusted, err := parseTrustedProxies([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatalf("parse trusted proxies: %v", err)
	}
	address := clientAddress("10.0.0.3:1234", "198.51.100.25, 10.0.0.2", trusted)
	if address != "198.51.100.25" {
		t.Fatalf("expected forwarded client address, got %q", address)
	}
}

func TestClientAddressUsesRightmostUntrustedForwardedAddress(t *testing.T) {
	trusted, err := parseTrustedProxies([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatalf("parse trusted proxies: %v", err)
	}
	address := clientAddress("10.0.0.3:1234", "192.0.2.99, 198.51.100.25", trusted)
	if address != "198.51.100.25" {
		t.Fatalf("expected rightmost untrusted address, got %q", address)
	}
}
