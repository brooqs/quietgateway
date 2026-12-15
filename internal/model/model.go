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
	ID               int64         `json:"id"`
	Name             string        `json:"name"`
	DomainNames      []string      `json:"domainNames"`
	ForwardScheme    string        `json:"forwardScheme"`
	ForwardHost      string        `json:"forwardHost"`
	ForwardPort      int           `json:"forwardPort"`
	WebSocketEnabled bool          `json:"websocketEnabled"`
	Enabled          bool          `json:"enabled"`
	AdvancedConfig   string        `json:"advancedConfig"`
	CustomHeaders    []ProxyHeader `json:"customHeaders"`
	CreatedAt        time.Time     `json:"createdAt"`
	UpdatedAt        time.Time     `json:"updatedAt"`
}

// ProxyHeader is an additional header forwarded to the upstream service.
type ProxyHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
