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
