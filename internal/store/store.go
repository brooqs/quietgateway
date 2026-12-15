package store

import (
	"context"
	"errors"
	"time"

	"github.com/brooqs/npm-go/internal/model"
)

var (
	// ErrNotFound is returned when a requested record does not exist.
	ErrNotFound = errors.New("record not found")
	// ErrConflict is returned when a unique record already exists.
	ErrConflict = errors.New("record conflicts with an existing record")
)

// Store is the persistence contract used by the HTTP and Nginx layers.
type Store interface {
	Migrate(ctx context.Context) error
	BootstrapAdmin(ctx context.Context, email, password, name string) (bool, error)
	UserByEmail(ctx context.Context, email string) (model.User, error)
	CreateSession(ctx context.Context, tokenHash string, userID int64, expiresAt time.Time) error
	UserBySessionHash(ctx context.Context, tokenHash string) (model.User, error)
	DeleteSession(ctx context.Context, tokenHash string) error

	ListProxyHosts(ctx context.Context) ([]model.ProxyHost, error)
	ProxyHostByID(ctx context.Context, id int64) (model.ProxyHost, error)
	CreateProxyHost(ctx context.Context, host model.ProxyHost) (model.ProxyHost, error)
	UpdateProxyHost(ctx context.Context, host model.ProxyHost) (model.ProxyHost, error)
	DeleteProxyHost(ctx context.Context, id int64) error
	Close() error
}
