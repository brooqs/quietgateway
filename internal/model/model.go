package model

import "time"

// User represents an administrator or API user.
type User struct {
	ID           int64     `json:"id"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"-"`
	Name         string    `json:"name"`
	CreatedAt    time.Time `json:"createdAt"`
	UpdatedAt    time.Time `json:"updatedAt"`
}

// ProxyHost represents a managed reverse proxy virtual host.
type ProxyHost struct {
	ID               int64     `json:"id"`
	Name             string    `json:"name"`
	DomainNames      []string  `json:"domainNames"`
	ForwardScheme    string    `json:"forwardScheme"`
	ForwardHost      string    `json:"forwardHost"`
	ForwardPort      int       `json:"forwardPort"`
	WebSocketEnabled bool      `json:"websocketEnabled"`
	Enabled          bool      `json:"enabled"`
	CreatedAt        time.Time `json:"createdAt"`
	UpdatedAt        time.Time `json:"updatedAt"`
}
