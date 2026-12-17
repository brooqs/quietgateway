// Package wan manages the PPPoE uplink of a gateway host: peer
// configuration generation for pppd (rp-pppoe plugin), managed
// chap-secrets credentials, connect/disconnect, and live link state.
package wan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
)

const (
	// DefaultPPPInterface is the pppd unit interface used by default.
	DefaultPPPInterface = "ppp0"
	// DefaultMTU is the PPPoE payload MTU.
	DefaultMTU = 1492
	// PeerName is the pppd peers file name managed by quietgateway.
	PeerName = "quietgateway-wan"
	// ChapSecretsBegin and ChapSecretsEnd delimit the managed block in
	// /etc/ppp/chap-secrets; existing entries outside the block are kept.
	ChapSecretsBegin = "# BEGIN quietgateway"
	ChapSecretsEnd   = "# END quietgateway"
)

var (
	ethernetPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)
	pppPattern      = regexp.MustCompile(`^ppp[0-9]{1,3}$`)
)

// Validate checks the WAN configuration fields.
func Validate(cfg model.WANConfig) error {
	if cfg.EthernetInterface == "" {
		if cfg.Enabled {
			return fmt.Errorf("ethernet interface is required when WAN is enabled")
		}
	} else if !ethernetPattern.MatchString(cfg.EthernetInterface) || cfg.EthernetInterface == "lo" {
		return fmt.Errorf("ethernet interface %q is invalid", cfg.EthernetInterface)
	}
	if cfg.PPPInterface == "" {
		cfg.PPPInterface = DefaultPPPInterface
	}
	if !pppPattern.MatchString(cfg.PPPInterface) {
		return fmt.Errorf("ppp interface must look like ppp0")
	}
	if strings.TrimSpace(cfg.Username) == "" {
		if cfg.Enabled {
			return fmt.Errorf("username is required when WAN is enabled")
		}
	} else {
		if strings.ContainsAny(cfg.Username, "\r\n") || len(cfg.Username) > 256 {
			return fmt.Errorf("username contains invalid characters")
		}
	}
	if cfg.MTU < 576 || cfg.MTU > 1500 {
		return fmt.Errorf("MTU must be between 576 and 1500 (PPPoE typically 1492)")
	}
	if strings.ContainsAny(cfg.ServiceName, "\r\n") || len(cfg.ServiceName) > 128 {
		return fmt.Errorf("service name contains invalid characters")
	}
	return nil
}

// ValidatePassword rejects credentials that cannot be stored safely in
// chap-secrets.
func ValidatePassword(password string) error {
	if strings.ContainsAny(password, "\r\n") {
		return fmt.Errorf("password must not contain line breaks")
	}
	if len(password) > 256 {
		return fmt.Errorf("password must be at most 256 characters")
	}
	return nil
}

// pppUnit extracts the unit number from pppN.
func pppUnit(pppInterface string) string {
	return strings.TrimPrefix(pppInterface, "ppp")
}

// escapeQuoted escapes a value for a quoted pppd/chap-secrets token.
func escapeQuoted(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	return value
}

// RenderPeerFile renders the pppd peers configuration for the WAN link.
// The file contains no credentials; the password lives in chap-secrets.
func RenderPeerFile(cfg model.WANConfig) (string, error) {
	if err := Validate(cfg); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("# Managed by quietgateway — manual edits are overwritten.\n")
	b.WriteString("plugin rp-pppoe.so\n")
	fmt.Fprintf(&b, "nic-%s\n", cfg.EthernetInterface)
	fmt.Fprintf(&b, "user \"%s\"\n", escapeQuoted(cfg.Username))
	b.WriteString("noauth\n")
	b.WriteString("hide-password\n")
	b.WriteString("ipcp-accept-local\n")
	b.WriteString("ipcp-accept-remote\n")
	b.WriteString("noipdefault\n")
	fmt.Fprintf(&b, "mtu %d\n", cfg.MTU)
	fmt.Fprintf(&b, "mru %d\n", cfg.MTU)
	fmt.Fprintf(&b, "unit %s\n", pppUnit(cfg.PPPInterface))
	if cfg.DefaultRoute {
		b.WriteString("defaultroute\n")
		b.WriteString("replacedefaultroute\n")
	} else {
		b.WriteString("nodefaultroute\n")
	}
	// Keep the link alive across ISP drops and renegotiation without a
	// manual reconnect from the panel.
	b.WriteString("persist\n")
	b.WriteString("lcp-echo-interval 20\n")
	b.WriteString("lcp-echo-failure 3\n")
	b.WriteString("holdoff 10\n")
	b.WriteString("maxfail 0\n")
	if cfg.ServiceName != "" {
		fmt.Fprintf(&b, "rp_pppoe_service \"%s\"\n", escapeQuoted(cfg.ServiceName))
	}
	return b.String(), nil
}

// RenderChapSecrets updates chap-secrets content: any previous managed
// block is replaced, all other entries are preserved verbatim.
func RenderChapSecrets(existing, username, password string) (string, error) {
	if strings.TrimSpace(username) == "" {
		return "", fmt.Errorf("username is required")
	}
	if strings.ContainsAny(username, "\r\n") {
		return "", fmt.Errorf("username must not contain line breaks")
	}
	if err := ValidatePassword(password); err != nil {
		return "", err
	}

	lines := strings.Split(strings.ReplaceAll(existing, "\r\n", "\n"), "\n")
	kept := make([]string, 0, len(lines))
	inside := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		switch trimmed {
		case ChapSecretsBegin:
			inside = true
			continue
		case ChapSecretsEnd:
			inside = false
			continue
		}
		if inside {
			continue
		}
		kept = append(kept, line)
	}
	// Trim trailing blank lines so the managed block stays tidy.
	for len(kept) > 0 && strings.TrimSpace(kept[len(kept)-1]) == "" {
		kept = kept[:len(kept)-1]
	}
	block := []string{
		ChapSecretsBegin,
		fmt.Sprintf("\"%s\" * \"%s\"", escapeQuoted(username), escapeQuoted(password)),
		ChapSecretsEnd,
	}
	result := append(kept, block...)
	return strings.Join(result, "\n") + "\n", nil
}

// State is the live PPPoE link state.
type State struct {
	Connected     bool
	Address       string
	UptimeSeconds int64
}

// Status is the operational view returned by the API.
type Status struct {
	Connected         bool   `json:"connected"`
	Address           string `json:"address,omitempty"`
	UptimeSeconds     int64  `json:"uptimeSeconds,omitempty"`
	PasswordSet       bool   `json:"passwordSet"`
	PlatformSupported bool   `json:"platformSupported"`
}

// InterfaceInfo describes one host network interface for the WAN form.
type InterfaceInfo struct {
	Name      string   `json:"name"`
	Up        bool     `json:"up"`
	Addresses []string `json:"addresses,omitempty"`
}

// Backend applies a WAN configuration on the platform and reports link
// state. The fake backend keeps the logic testable without pppd.
type Backend interface {
	Available() error
	// Interfaces lists candidate ethernet interfaces for the WAN form.
	Interfaces() ([]InterfaceInfo, error)
	// Apply writes the pppd peer configuration and chap-secrets block.
	Apply(cfg model.WANConfig, password string) error
	// Up starts the pppd call for the managed peer.
	Up(ctx context.Context, cfg model.WANConfig, password string) error
	// Down stops the pppd call.
	Down(ctx context.Context, cfg model.WANConfig) error
	// State reports the current link state of the configured interface.
	State(ctx context.Context, cfg model.WANConfig) (State, error)
}

// sysfsUptime returns how long the interface has existed, best-effort.
func sysfsUptime(interfaceName string, now time.Time) int64 {
	info, err := os.Stat(filepath.Join("/sys/class/net", interfaceName))
	if err != nil {
		return 0
	}
	seconds := int64(now.Sub(info.ModTime()).Seconds())
	if seconds < 0 {
		return 0
	}
	return seconds
}
