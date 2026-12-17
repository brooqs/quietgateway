package wan

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/brooqs/quietgateway/internal/model"
)

// ErrUnavailable is returned when the platform cannot manage PPPoE.
var ErrUnavailable = fmt.Errorf("pppoe wan management is only available on linux with ppp installed")

// LinuxBackend writes pppd configuration under /etc/ppp and controls the
// link through pon/poff (or pppd directly when pon is absent).
type LinuxBackend struct {
	PPPDir       string // default /etc/ppp
	PonPath      string // default "pon"
	PoffPath     string // default "poff"
	PPPDCallPath string // used when pon/poff are missing: pppd call <peer>
}

// NewLinuxBackend returns the pppd-backed WAN backend.
func NewLinuxBackend() (*LinuxBackend, error) {
	if runtime.GOOS != "linux" {
		return nil, ErrUnavailable
	}
	return &LinuxBackend{
		PPPDir:       "/etc/ppp",
		PonPath:      "pon",
		PoffPath:     "poff",
		PPPDCallPath: "pppd",
	}, nil
}

func (b *LinuxBackend) Available() error {
	if runtime.GOOS != "linux" {
		return ErrUnavailable
	}
	if _, err := exec.LookPath("pppd"); err != nil {
		return fmt.Errorf("pppd not found: install the ppp package: %w", err)
	}
	return nil
}

func (b *LinuxBackend) peerPath() string {
	return filepath.Join(b.PPPDir, "peers", PeerName)
}

func (b *LinuxBackend) chapSecretsPath() string {
	return filepath.Join(b.PPPDir, "chap-secrets")
}

// Interfaces lists candidate ethernet interfaces sorted by name so the
// form can offer a select instead of free text. Virtual interfaces that
// cannot carry PPPoE (ppp units, docker bridges, tunnels) are filtered.
func (b *LinuxBackend) Interfaces() ([]InterfaceInfo, error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	result := make([]InterfaceInfo, 0, len(all))
	for _, iface := range all {
		if iface.Flags&net.FlagLoopback != 0 || !candidateEthernetInterface(iface.Name) {
			continue
		}
		info := InterfaceInfo{
			Name: iface.Name,
			Up:   iface.Flags&net.FlagUp != 0,
		}
		if addrs, err := iface.Addrs(); err == nil {
			for _, addr := range addrs {
				ipNet, ok := addr.(*net.IPNet)
				if !ok || ipNet.IP.IsLinkLocalUnicast() {
					continue
				}
				info.Addresses = append(info.Addresses, ipNet.IP.String())
			}
		}
		result = append(result, info)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result, nil
}

// candidateEthernetInterface reports whether the interface can carry a
// PPPoE session (physical NICs, bonds, bridges, VLAN sub-interfaces).
func candidateEthernetInterface(name string) bool {
	for _, prefix := range []string{"ppp", "docker", "br-", "veth", "tailscale", "tun", "tap", "wg", "lo"} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	return name != ""
}

// Apply writes the peers file and updates the managed chap-secrets block.
func (b *LinuxBackend) Apply(cfg model.WANConfig, password string) error {
	peers, err := RenderPeerFile(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(b.PPPDir, "peers"), 0o700); err != nil {
		return fmt.Errorf("create peers directory: %w", err)
	}
	if err := writeFileAtomic(b.peerPath(), []byte(peers), 0o600); err != nil {
		return fmt.Errorf("write pppd peer file: %w", err)
	}
	existing, err := os.ReadFile(b.chapSecretsPath())
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read chap-secrets: %w", err)
	}
	updated, err := RenderChapSecrets(string(existing), cfg.Username, password)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(b.chapSecretsPath(), []byte(updated), 0o600); err != nil {
		return fmt.Errorf("write chap-secrets: %w", err)
	}
	return nil
}

// Up starts the pppd call for the managed peer. It is idempotent: when the
// managed peer is already running it returns nil, and when another pppd
// owns the PPP interface it refuses to start a competing session.
func (b *LinuxBackend) Up(ctx context.Context, cfg model.WANConfig, password string) error {
	if err := b.Available(); err != nil {
		return err
	}
	if managedPeerRunning() {
		return nil
	}
	if pid := pppInterfacePID(cfg.PPPInterface); pid > 0 && isPPPDProcess(pid) {
		return fmt.Errorf("PPP interface %s is already managed by another pppd (pid %d)", cfg.PPPInterface, pid)
	}
	if cfg.EthernetInterface != "" {
		if err := ensureEthernetUp(cfg.EthernetInterface); err != nil {
			return err
		}
	}
	if _, err := exec.LookPath(b.PonPath); err == nil {
		return runFixed(ctx, b.PonPath, PeerName)
	}
	return runFixed(ctx, b.PPPDCallPath, "call", PeerName)
}

// ensureEthernetUp brings the PPPoE NIC up; after a reboot the interface
// may still be administratively down because it has no ifupdown stanza.
func ensureEthernetUp(name string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("find ethernet interface %s: %w", name, err)
	}
	if link.Attrs() != nil && link.Attrs().Flags&net.FlagUp != 0 {
		return nil
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("bring ethernet interface %s up: %w", name, err)
	}
	return nil
}

// Down stops the pppd call.
func (b *LinuxBackend) Down(ctx context.Context, cfg model.WANConfig) error {
	if _, err := exec.LookPath(b.PoffPath); err == nil {
		return runFixed(ctx, b.PoffPath, PeerName)
	}
	// Best effort: ask pppd to terminate the peer by pid file.
	pidFile := filepath.Join(b.PPPDir, cfg.PPPInterface+".pid")
	if data, err := os.ReadFile(pidFile); err == nil {
		var pid int
		if _, scanErr := fmt.Sscanf(strings.TrimSpace(string(data)), "%d", &pid); scanErr == nil && pid > 1 {
			if proc, findErr := os.FindProcess(pid); findErr == nil {
				_ = proc.Signal(os.Interrupt)
				return nil
			}
		}
	}
	return fmt.Errorf("poff not found and no pid file for %s", cfg.PPPInterface)
}

// State reports the live link state from the network interface.
func (b *LinuxBackend) State(ctx context.Context, cfg model.WANConfig) (State, error) {
	interfaceName := cfg.PPPInterface
	if interfaceName == "" {
		interfaceName = DefaultPPPInterface
	}
	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return State{Connected: false}, nil
	}
	address := ""
	if addrs, err := iface.Addrs(); err == nil {
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP.To4() == nil || ipNet.IP.IsLinkLocalUnicast() {
				continue
			}
			address = ipNet.IP.String()
			break
		}
	}
	state := State{Connected: iface.Flags&net.FlagUp != 0 && address != "", Address: address}
	if state.Connected {
		state.UptimeSeconds = sysfsUptime(interfaceName, time.Now())
	}
	return state, nil
}

// runFixed executes a command with fixed arguments and bounded timeout.
func runFixed(ctx context.Context, name string, args ...string) error {
	cmdCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, name, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

// writeFileAtomic writes a file via temp file + rename with 0600.
func writeFileAtomic(path string, content []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".quietgateway-wan-*.tmp")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if err := temp.Chmod(mode); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(content); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(tempName, path)
}

var _ Backend = (*LinuxBackend)(nil)
