package store

import (
	"context"
	"errors"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
)

var (
	// ErrNotFound is returned when a requested record does not exist.
	ErrNotFound = errors.New("record not found")
	// ErrConflict is returned when a unique record already exists.
	ErrConflict = errors.New("record conflicts with an existing record")
	// ErrCredentialsChanged is returned when credentials change during an operation.
	ErrCredentialsChanged = errors.New("credentials changed during the operation")
)

// Store is the persistence contract used by the HTTP and Nginx layers.
type Store interface {
	Migrate(ctx context.Context) error
	BootstrapAdmin(ctx context.Context, email, password, name string) (bool, error)
	UserByEmail(ctx context.Context, email string) (model.User, error)
	ChangePassword(ctx context.Context, userID int64, passwordHash, currentTokenHash, newTokenHash string, expiresAt time.Time) error
	ResetPassword(ctx context.Context, email, passwordHash string) error
	CreateSession(ctx context.Context, tokenHash string, userID, credentialVersion int64, expiresAt time.Time) error
	UserBySessionHash(ctx context.Context, tokenHash string) (model.User, error)
	DeleteSession(ctx context.Context, tokenHash string) error

	ListProxyHosts(ctx context.Context) ([]model.ProxyHost, error)
	ProxyHostByID(ctx context.Context, id int64) (model.ProxyHost, error)
	CreateProxyHost(ctx context.Context, host model.ProxyHost) (model.ProxyHost, error)
	UpdateProxyHost(ctx context.Context, host model.ProxyHost) (model.ProxyHost, error)
	DeleteProxyHost(ctx context.Context, id int64) error

	ListEdgeNodes(ctx context.Context) ([]model.EdgeNode, error)
	EdgeNodeByID(ctx context.Context, id int64) (model.EdgeNode, error)
	CreateEdgeNode(ctx context.Context, node model.EdgeNode) (model.EdgeNode, error)
	UpdateEdgeNode(ctx context.Context, node model.EdgeNode) error
	DeleteEdgeNode(ctx context.Context, id int64) error

	GetSetting(ctx context.Context, key string) (string, error)
	SetSetting(ctx context.Context, key, value string) error

	ListAccessLists(ctx context.Context) ([]model.AccessList, error)
	AccessListByID(ctx context.Context, id int64) (model.AccessList, error)
	CreateAccessList(ctx context.Context, accessList model.AccessList) (model.AccessList, error)
	UpdateAccessList(ctx context.Context, accessList model.AccessList) (model.AccessList, error)
	DeleteAccessList(ctx context.Context, id int64) error

	ListCertificates(ctx context.Context) ([]model.Certificate, error)
	CertificateByID(ctx context.Context, id int64) (model.Certificate, error)
	CreateCertificate(ctx context.Context, certificate model.Certificate) (model.Certificate, error)
	UpdateCertificate(ctx context.Context, certificate model.Certificate) (model.Certificate, error)
	DeleteCertificate(ctx context.Context, id int64) error
	ListDueCertificates(ctx context.Context, before time.Time) ([]model.Certificate, error)

	GetWireGuardConfig(ctx context.Context) (model.WireGuardConfig, error)
	SaveWireGuardConfig(ctx context.Context, cfg model.WireGuardConfig) error
	ListWireGuardPeers(ctx context.Context) ([]model.WireGuardPeer, error)
	WireGuardPeerByID(ctx context.Context, id int64) (model.WireGuardPeer, error)
	CreateWireGuardPeer(ctx context.Context, peer model.WireGuardPeer) (model.WireGuardPeer, error)
	UpdateWireGuardPeer(ctx context.Context, peer model.WireGuardPeer) error
	DeleteWireGuardPeer(ctx context.Context, id int64) error

	GetFirewallState(ctx context.Context) (model.FirewallState, error)
	SaveFirewallState(ctx context.Context, state model.FirewallState) error

	GetWANConfig(ctx context.Context) (model.WANConfig, error)
	SaveWANConfig(ctx context.Context, cfg model.WANConfig) error

	RecordMetricSample(ctx context.Context, sample model.MetricSample) error
	ListMetricSamples(ctx context.Context, entityType string, entityID int64, since time.Time) ([]model.MetricSample, error)
	PruneMetricSamples(ctx context.Context, before time.Time) error
	Close() error
}
