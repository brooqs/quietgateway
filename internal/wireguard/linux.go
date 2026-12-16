//go:build linux

package wireguard

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/brooqs/quietgateway/internal/model"
)

// LinuxBackend manages a kernel WireGuard interface through netlink and
// wgctrl. It only ever touches the interface named in the configuration;
// pre-existing interfaces such as wg0 are never modified.
type LinuxBackend struct {
	client *wgctrl.Client
}

// newLinuxBackend opens the WireGuard control client, proving kernel
// support before the service starts using this backend.
func newLinuxBackend() (*LinuxBackend, error) {
	client, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("open wireguard control client: %w", err)
	}
	return &LinuxBackend{client: client}, nil
}

// Available implements Backend.
func (b *LinuxBackend) Available() error {
	if b == nil || b.client == nil {
		return fmt.Errorf("wireguard control client is not open")
	}
	return nil
}

// Apply creates or updates the managed interface so its runtime state
// matches the desired configuration and enabled peer list exactly.
func (b *LinuxBackend) Apply(ctx context.Context, cfg model.WireGuardConfig, privateKey string, peers []model.WireGuardPeer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := b.Available(); err != nil {
		return err
	}

	link, err := ensureInterface(cfg.InterfaceName, cfg.MTU)
	if err != nil {
		return err
	}
	if err := ensureAddress(link, cfg.SubnetCIDR); err != nil {
		return err
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("bring interface %s up: %w", cfg.InterfaceName, err)
	}

	privateKeyBytes, err := decodePrivateKey(privateKey)
	if err != nil {
		return err
	}
	listenPort := cfg.ListenPort
	peerConfigs := make([]wgtypes.PeerConfig, 0, len(peers))
	for _, peer := range peers {
		publicKey, err := DecodePublicKey(peer.PublicKey)
		if err != nil {
			return fmt.Errorf("peer %s: %w", peer.Name, err)
		}
		allowedIP, err := netip.ParseAddr(peer.Address)
		if err != nil {
			return fmt.Errorf("peer %s: invalid tunnel address %q: %w", peer.Name, peer.Address, err)
		}
		peerConfigs = append(peerConfigs, wgtypes.PeerConfig{
			PublicKey:  wgtypes.Key(publicKey),
			AllowedIPs: []net.IPNet{singleHostIPNet(allowedIP)},
		})
	}

	deviceConfig := wgtypes.Config{
		PrivateKey:   &privateKeyBytes,
		ListenPort:   &listenPort,
		ReplacePeers: true,
		Peers:        peerConfigs,
	}
	if err := b.client.ConfigureDevice(cfg.InterfaceName, deviceConfig); err != nil {
		return fmt.Errorf("configure wireguard device %s: %w", cfg.InterfaceName, err)
	}
	return nil
}

// Down implements Backend.
func (b *LinuxBackend) Down(ctx context.Context, cfg model.WireGuardConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := b.Available(); err != nil {
		return err
	}
	link, err := netlink.LinkByName(cfg.InterfaceName)
	if err != nil {
		// Already gone; nothing to do.
		return nil
	}
	if err := netlink.LinkDel(link); err != nil {
		return fmt.Errorf("delete interface %s: %w", cfg.InterfaceName, err)
	}
	return nil
}

// Status implements Backend.
func (b *LinuxBackend) Status(ctx context.Context, cfg model.WireGuardConfig) ([]PeerStatus, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := b.Available(); err != nil {
		return nil, err
	}
	device, err := b.client.Device(cfg.InterfaceName)
	if err != nil {
		return nil, fmt.Errorf("read wireguard device %s: %w", cfg.InterfaceName, err)
	}
	statuses := make([]PeerStatus, 0, len(device.Peers))
	for _, peer := range device.Peers {
		handshake := peer.LastHandshakeTime
		var handshakePtr *time.Time
		if !handshake.IsZero() {
			handshakeCopy := handshake
			handshakePtr = &handshakeCopy
		}
		statuses = append(statuses, PeerStatus{
			PublicKey:     peer.PublicKey.String(),
			LastHandshake: handshakePtr,
			RxBytes:       peer.ReceiveBytes,
			TxBytes:       peer.TransmitBytes,
		})
	}
	return statuses, nil
}

// ensureInterface returns the managed link, creating it when missing and
// enforcing the configured MTU.
func ensureInterface(name string, mtu int) (netlink.Link, error) {
	link, err := netlink.LinkByName(name)
	if err == nil {
		if link.Type() != "wireguard" {
			return nil, fmt.Errorf("interface %s already exists and is not a wireguard device", name)
		}
		if mtu > 0 && link.Attrs().MTU != mtu {
			if err := netlink.LinkSetMTU(link, mtu); err != nil {
				return nil, fmt.Errorf("set MTU on %s: %w", name, err)
			}
		}
		return link, nil
	}
	created := &netlink.Wireguard{
		LinkAttrs: netlink.LinkAttrs{
			Name: name,
			MTU:  mtu,
		},
	}
	if err := netlink.LinkAdd(created); err != nil {
		return nil, fmt.Errorf("create wireguard interface %s: %w", name, err)
	}
	link, err = netlink.LinkByName(name)
	if err != nil {
		return nil, fmt.Errorf("find created interface %s: %w", name, err)
	}
	return link, nil
}

// ensureAddress assigns the server address with the tunnel subnet prefix,
// replacing stale addresses on the managed interface.
func ensureAddress(link netlink.Link, subnetCIDR string) error {
	prefix, err := netip.ParsePrefix(subnetCIDR)
	if err != nil {
		return fmt.Errorf("parse subnet: %w", err)
	}
	prefix = prefix.Masked()
	serverAddress, err := ServerAddressFromSubnet(subnetCIDR)
	if err != nil {
		return err
	}
	addr, err := netip.ParseAddr(serverAddress)
	if err != nil {
		return fmt.Errorf("parse server address: %w", err)
	}
	desired := &netlink.Addr{
		IPNet: singleHostPrefixIPNet(addr, prefix.Bits()),
	}

	existing, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("list addresses on %s: %w", link.Attrs().Name, err)
	}
	for _, current := range existing {
		if current.IPNet != nil && current.IPNet.String() == desired.IPNet.String() {
			return nil
		}
		// Only managed-tunnel addresses belong here; flush stale ones.
		if err := netlink.AddrDel(link, &current); err != nil {
			return fmt.Errorf("remove stale address on %s: %w", link.Attrs().Name, err)
		}
	}
	if err := netlink.AddrAdd(link, desired); err != nil {
		return fmt.Errorf("add address to %s: %w", link.Attrs().Name, err)
	}
	return nil
}

// decodePrivateKey converts the stored base64 private key into a
// wgtypes.Key, validating its length in the process.
func decodePrivateKey(privateKey string) (wgtypes.Key, error) {
	raw, err := keyEncoding.DecodeString(privateKey)
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("decode server private key: %w", err)
	}
	if len(raw) != 32 {
		return wgtypes.Key{}, fmt.Errorf("server private key must be 32 bytes, got %d", len(raw))
	}
	// Round-trip through the shared key derivation to prove the material
	// is usable before touching the device.
	if _, err := curve25519.X25519(raw, curve25519.Basepoint); err != nil {
		return wgtypes.Key{}, fmt.Errorf("validate server private key: %w", err)
	}
	return wgtypes.Key(raw), nil
}

// singleHostIPNet returns a /32 network covering exactly one address.
func singleHostIPNet(addr netip.Addr) net.IPNet {
	raw := addr.As4()
	return net.IPNet{
		IP:   net.IP(raw[:]),
		Mask: net.CIDRMask(32, 32),
	}
}

// singleHostPrefixIPNet returns an IPNet for addr with the given prefix
// length (IPv4 only, matching the validated configuration).
func singleHostPrefixIPNet(addr netip.Addr, bits int) *net.IPNet {
	raw := addr.As4()
	return &net.IPNet{
		IP:   net.IP(raw[:]),
		Mask: net.CIDRMask(bits, 32),
	}
}

// PlatformBackend returns the Linux netlink/wgctrl backend.
func PlatformBackend() (Backend, error) {
	return newLinuxBackend()
}

var _ Backend = (*LinuxBackend)(nil)
