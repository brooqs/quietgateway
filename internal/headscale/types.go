package headscale

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrNotConfigured is returned when no Headscale connection has been saved.
var ErrNotConfigured = errors.New("headscale is not configured")

// ValidationError marks caller-correctable input problems.
type ValidationError struct{ Message string }

func (e *ValidationError) Error() string { return e.Message }

// IsValidationError reports whether err is a validation error.
func IsValidationError(err error) bool {
	var target *ValidationError
	return errors.As(err, &target)
}

func validationErrorf(format string, args ...any) *ValidationError {
	return &ValidationError{Message: fmt.Sprintf(format, args...)}
}

// UpstreamError is a non-2xx response from Headscale.
type UpstreamError struct {
	Status int
	Body   string
	Method string
	Path   string
}

func (e *UpstreamError) Error() string {
	body := strings.TrimSpace(e.Body)
	if len(body) > 300 {
		body = body[:300] + "…"
	}
	if body == "" {
		return fmt.Sprintf("headscale API %s %s returned HTTP %d", e.Method, e.Path, e.Status)
	}
	return fmt.Sprintf("headscale API %s %s returned HTTP %d: %s", e.Method, e.Path, e.Status, body)
}

// Config is the public Headscale connection configuration (no API key).
type Config struct {
	APIURL           string `json:"apiUrl"`
	LoginServer      string `json:"loginServer"`
	APIKeyConfigured bool   `json:"apiKeyConfigured"`
}

// Status is the connection status shown in the panel.
type Status struct {
	Configured bool         `json:"configured"`
	Connected  bool         `json:"connected"`
	Error      string       `json:"error,omitempty"`
	Version    *VersionInfo `json:"version,omitempty"`
	Config     Config       `json:"config"`
}

// VersionInfo mirrors GET /version on Headscale.
type VersionInfo struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildTime string `json:"buildTime"`
	Dirty     bool   `json:"dirty"`
	Go        struct {
		Version string `json:"version"`
		OS      string `json:"os"`
		Arch    string `json:"arch"`
	} `json:"go"`
}

// User is the Headscale user DTO. Headscale serialises numeric ids as JSON
// strings; keep them as strings here as well.
type User struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	CreatedAt   string `json:"createdAt"`
	DisplayName string `json:"displayName,omitempty"`
	Email       string `json:"email,omitempty"`
}

// NodeUser is the slim user object embedded in node rows.
type NodeUser struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	CreatedAt string `json:"createdAt"`
}

// Node is the raw Headscale node DTO. It is never returned directly to the
// browser: the service converts it into NodeView and redacts key material.
type Node struct {
	ID              string      `json:"id"`
	MachineKey      string      `json:"machineKey"`
	NodeKey         string      `json:"nodeKey"`
	DiscoKey        string      `json:"discoKey"`
	IPAddresses     []string    `json:"ipAddresses"`
	Name            string      `json:"name"`
	Hostname        string      `json:"hostname"`
	GivenName       string      `json:"givenName"`
	User            NodeUser    `json:"user"`
	LastSeen        string      `json:"lastSeen"`
	Expiry          string      `json:"expiry"`
	PreAuthKey      *PreAuthKey `json:"preAuthKey"`
	CreatedAt       string      `json:"createdAt"`
	RegisterMethod  string      `json:"registerMethod"`
	Online          bool        `json:"online"`
	ApprovedRoutes  []string    `json:"approvedRoutes"`
	AvailableRoutes []string    `json:"availableRoutes"`
	SubnetRoutes    []string    `json:"subnetRoutes"`
	Tags            []string    `json:"tags"`
}

// PreAuthKey is the Headscale preauth key DTO.
type PreAuthKey struct {
	ID         string    `json:"id"`
	Key        string    `json:"key"`
	User       NodeUser  `json:"user"`
	Reusable   bool      `json:"reusable"`
	Ephemeral  bool      `json:"ephemeral"`
	Used       bool      `json:"used"`
	Expiration time.Time `json:"expiration"`
	CreatedAt  time.Time `json:"createdAt"`
	ACLTags    []string  `json:"aclTags"`
}

// PreAuthKeyView is the sanitized preauth key returned by the API. The
// Headscale key value is only included on the create response; list views
// never carry it.
type PreAuthKeyView struct {
	ID         string   `json:"id"`
	Reusable   bool     `json:"reusable"`
	Ephemeral  bool     `json:"ephemeral"`
	Used       bool     `json:"used"`
	Expiration string   `json:"expiration"`
	CreatedAt  string   `json:"createdAt"`
	ACLTags    []string `json:"aclTags"`
}

// NodeView is the sanitized node returned to the browser: key material is
// reduced to short prefixes.
type NodeView struct {
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	GivenName        string          `json:"givenName"`
	Hostname         string          `json:"hostname"`
	User             NodeUser        `json:"user"`
	IPAddresses      []string        `json:"ipAddresses"`
	Online           bool            `json:"online"`
	LastSeen         string          `json:"lastSeen"`
	Expiry           string          `json:"expiry"`
	CreatedAt        string          `json:"createdAt"`
	RegisterMethod   string          `json:"registerMethod"`
	ApprovedRoutes   []string        `json:"approvedRoutes"`
	AvailableRoutes  []string        `json:"availableRoutes"`
	SubnetRoutes     []string        `json:"subnetRoutes"`
	Tags             []string        `json:"tags"`
	MachineKeyPrefix string          `json:"machineKeyPrefix"`
	NodeKeyPrefix    string          `json:"nodeKeyPrefix"`
	DiscoKeyPrefix   string          `json:"discoKeyPrefix"`
	PreAuthKey       *PreAuthKeyView `json:"preAuthKey,omitempty"`
}

// Overview is the dashboard summary.
type Overview struct {
	Version      VersionInfo `json:"version"`
	UserCount    int         `json:"userCount"`
	NodeCount    int         `json:"nodeCount"`
	OnlineNodes  int         `json:"onlineNodes"`
	OfflineNodes int         `json:"offlineNodes"`
	LastSeen     string      `json:"lastSeen,omitempty"`
	LastSeenNode string      `json:"lastSeenNode,omitempty"`
}

// RegisterResult is returned after minting a preauth key for a new node.
type RegisterResult struct {
	Key     string   `json:"key"`
	Command string   `json:"command"`
	User    string   `json:"user"`
	Routes  []string `json:"routes"`
}

func keyPrefix(value string) string {
	if value == "" {
		return ""
	}
	const visible = 16
	if len(value) <= visible {
		return value
	}
	return value[:visible] + "…"
}

func sanitizeNode(node Node) NodeView {
	view := NodeView{
		ID:               node.ID,
		Name:             node.Name,
		GivenName:        node.GivenName,
		Hostname:         node.Hostname,
		User:             node.User,
		IPAddresses:      nonNilStrings(node.IPAddresses),
		Online:           node.Online,
		LastSeen:         node.LastSeen,
		Expiry:           node.Expiry,
		CreatedAt:        node.CreatedAt,
		RegisterMethod:   node.RegisterMethod,
		ApprovedRoutes:   nonNilStrings(node.ApprovedRoutes),
		AvailableRoutes:  nonNilStrings(node.AvailableRoutes),
		SubnetRoutes:     nonNilStrings(node.SubnetRoutes),
		Tags:             nonNilStrings(node.Tags),
		MachineKeyPrefix: keyPrefix(node.MachineKey),
		NodeKeyPrefix:    keyPrefix(node.NodeKey),
		DiscoKeyPrefix:   keyPrefix(node.DiscoKey),
	}
	if node.PreAuthKey != nil {
		view.PreAuthKey = &PreAuthKeyView{
			ID:         node.PreAuthKey.ID,
			Reusable:   node.PreAuthKey.Reusable,
			Ephemeral:  node.PreAuthKey.Ephemeral,
			Used:       node.PreAuthKey.Used,
			Expiration: formatTime(node.PreAuthKey.Expiration),
			CreatedAt:  formatTime(node.PreAuthKey.CreatedAt),
			ACLTags:    nonNilStrings(node.PreAuthKey.ACLTags),
		}
	}
	return view
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
