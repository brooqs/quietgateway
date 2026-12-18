package model

import "time"

// User represents an administrator or API user.
type User struct {
	ID                 int64     `json:"id"`
	Email              string    `json:"email"`
	PasswordHash       string    `json:"-"`
	Name               string    `json:"name"`
	MustChangePassword bool      `json:"mustChangePassword"`
	CredentialVersion  int64     `json:"-"`
	CreatedAt          time.Time `json:"createdAt"`
	UpdatedAt          time.Time `json:"updatedAt"`
}

// ProxyHost represents a managed reverse proxy virtual host.
type ProxyHost struct {
	ID                 int64         `json:"id"`
	NodeID             int64         `json:"nodeId"`
	Name               string        `json:"name"`
	DomainNames        []string      `json:"domainNames"`
	ForwardScheme      string        `json:"forwardScheme"`
	ForwardHost        string        `json:"forwardHost"`
	ForwardPort        int           `json:"forwardPort"`
	WebSocketEnabled   bool          `json:"websocketEnabled"`
	Enabled            bool          `json:"enabled"`
	CertificateID      *int64        `json:"certificateId,omitempty"`
	ForceSSL           bool          `json:"forceSSL"`
	AccessListID       *int64        `json:"accessListId,omitempty"`
	AccessList         *AccessList   `json:"-"`
	SSLCertificatePath string        `json:"-"`
	SSLPrivateKeyPath  string        `json:"-"`
	AdvancedConfig     string        `json:"advancedConfig"`
	CustomHeaders      []ProxyHeader `json:"customHeaders"`
	CreatedAt          time.Time     `json:"createdAt"`
	UpdatedAt          time.Time     `json:"updatedAt"`
}

// EdgeNode is a remote QuietGateway node agent managed by this hub.
type EdgeNode struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	URL        string     `json:"url"`
	SSHHost    string     `json:"sshHost,omitempty"`
	SSHPort    int        `json:"sshPort,omitempty"`
	SSHUser    string     `json:"sshUser,omitempty"`
	SSHHostKey string     `json:"sshHostKey,omitempty"`
	Version    string     `json:"version,omitempty"`
	LastError  string     `json:"lastError,omitempty"`
	LastSeenAt *time.Time `json:"lastSeenAt,omitempty"`
	CreatedAt  time.Time  `json:"createdAt"`
	UpdatedAt  time.Time  `json:"updatedAt"`
}

// ProxyHeader is an additional header forwarded to the upstream service.
type ProxyHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// AccessList is a reusable IP rule and HTTP basic authentication policy.
type AccessList struct {
	ID           int64              `json:"id"`
	Name         string             `json:"name"`
	SatisfyAny   bool               `json:"satisfyAny"`
	PassAuth     bool               `json:"passAuth"`
	Clients      []AccessListClient `json:"clients"`
	Users        []AccessListUser   `json:"users"`
	AuthFilePath string             `json:"-"`
	CreatedAt    time.Time          `json:"createdAt"`
	UpdatedAt    time.Time          `json:"updatedAt"`
}

// AccessListClient is one ordered Nginx allow or deny rule.
type AccessListClient struct {
	Address   string `json:"address"`
	Directive string `json:"directive"`
}

// AccessListUser is one HTTP basic authentication user.
type AccessListUser struct {
	Username     string `json:"username"`
	PasswordHash string `json:"-"`
}

// Certificate is a managed TLS certificate obtained through ACME DNS-01.
type Certificate struct {
	ID              int64      `json:"id"`
	Name            string     `json:"name"`
	Domains         []string   `json:"domains"`
	Email           string     `json:"email"`
	Provider        string     `json:"provider"`
	Status          string     `json:"status"`
	CertificatePath string     `json:"-"`
	PrivateKeyPath  string     `json:"-"`
	NotBefore       *time.Time `json:"notBefore,omitempty"`
	NotAfter        *time.Time `json:"notAfter,omitempty"`
	LastError       string     `json:"lastError,omitempty"`
	CreatedAt       time.Time  `json:"createdAt"`
	UpdatedAt       time.Time  `json:"updatedAt"`
}

// WireGuardConfig is the singleton VPN server configuration.
type WireGuardConfig struct {
	Enabled         bool      `json:"enabled"`
	InterfaceName   string    `json:"interfaceName"`
	ListenPort      int       `json:"listenPort"`
	SubnetCIDR      string    `json:"subnetCidr"`
	ServerAddress   string    `json:"serverAddress"`
	MTU             int       `json:"mtu"`
	DNS             string    `json:"dns"`
	EndpointHost    string    `json:"endpointHost"`
	AllowedNetworks []string  `json:"allowedNetworks"`
	PublicKey       string    `json:"publicKey"`
	PrivateKeyPath  string    `json:"-"`
	CreatedAt       time.Time `json:"createdAt"`
	UpdatedAt       time.Time `json:"updatedAt"`
}

// WireGuardPeer is one managed VPN client device profile. Only the peer
// public key is persisted; client private keys are shown once at creation.
type WireGuardPeer struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	Note          string     `json:"note"`
	Address       string     `json:"address"`
	PublicKey     string     `json:"publicKey"`
	Enabled       bool       `json:"enabled"`
	LastHandshake *time.Time `json:"lastHandshake,omitempty"`
	RxBytes       int64      `json:"rxBytes"`
	TxBytes       int64      `json:"txBytes"`
	CreatedAt     time.Time  `json:"createdAt"`
	UpdatedAt     time.Time  `json:"updatedAt"`
}

// FirewallState is the singleton host firewall state.
type FirewallState struct {
	Mode              string     `json:"mode"`
	SecurePending     bool       `json:"securePending"`
	PendingDeadline   *time.Time `json:"pendingDeadline,omitempty"`
	SSHPort           int        `json:"sshPort"`
	AllowedNetworks   []string   `json:"allowedNetworks"`
	AllowedInterfaces []string   `json:"allowedInterfaces"`
	NATInterface      string     `json:"natInterface"`
	CreatedAt         time.Time  `json:"createdAt"`
	UpdatedAt         time.Time  `json:"updatedAt"`
}

// MetricSample is one persisted resource sample for the hub or an edge node.
type MetricSample struct {
	EntityType       string
	EntityID         int64
	SampledAt        time.Time
	Online           bool
	Load1            float64
	CPUCount         int
	MemoryUsedBytes  uint64
	MemoryTotalBytes uint64
	DiskUsedBytes    uint64
	DiskTotalBytes   uint64
	UptimeSeconds    int64
}

// WANConfig is the singleton PPPoE uplink configuration. The password is
// stored only in a protected secret file and never in the database.
type WANConfig struct {
	Enabled           bool      `json:"enabled"`
	EthernetInterface string    `json:"ethernetInterface"`
	PPPInterface      string    `json:"pppInterface"`
	Username          string    `json:"username"`
	MTU               int       `json:"mtu"`
	DefaultRoute      bool      `json:"defaultRoute"`
	ServiceName       string    `json:"serviceName"`
	HasPassword       bool      `json:"hasPassword"`
	CreatedAt         time.Time `json:"createdAt"`
	UpdatedAt         time.Time `json:"updatedAt"`
}
