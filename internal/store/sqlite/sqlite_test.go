package sqlite

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/brooqs/npm-go/internal/model"
	"github.com/brooqs/npm-go/internal/store"
)

func TestProxyHostLifecycle(t *testing.T) {
	ctx := context.Background()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate database: %v", err)
	}

	created, err := db.BootstrapAdmin(ctx, "admin@example.com", "secret-password", "Administrator")
	if err != nil {
		t.Fatalf("bootstrap administrator: %v", err)
	}
	if !created {
		t.Fatal("expected administrator to be created")
	}
	created, err = db.BootstrapAdmin(ctx, "admin@example.com", "another-password", "Administrator")
	if err != nil {
		t.Fatalf("bootstrap existing administrator: %v", err)
	}
	if created {
		t.Fatal("existing administrator must not be replaced")
	}

	host, err := db.CreateProxyHost(ctx, model.ProxyHost{
		Name:             "Example application",
		DomainNames:      []string{"app.example.com", "www.example.com"},
		ForwardScheme:    "http",
		ForwardHost:      "127.0.0.1",
		ForwardPort:      8080,
		WebSocketEnabled: true,
		Enabled:          true,
	})
	if err != nil {
		t.Fatalf("create proxy host: %v", err)
	}
	if host.ID == 0 || len(host.DomainNames) != 2 {
		t.Fatalf("unexpected created host: %+v", host)
	}

	hosts, err := db.ListProxyHosts(ctx)
	if err != nil {
		t.Fatalf("list proxy hosts: %v", err)
	}
	if len(hosts) != 1 {
		t.Fatalf("expected one proxy host, got %d", len(hosts))
	}
	if len(hosts[0].DomainNames) != 2 {
		t.Fatalf("expected two domains, got %+v", hosts[0].DomainNames)
	}

	updated, err := db.UpdateProxyHost(ctx, model.ProxyHost{
		ID:               host.ID,
		Name:             "Updated application",
		DomainNames:      []string{"new.example.com"},
		ForwardScheme:    "https",
		ForwardHost:      "backend.internal",
		ForwardPort:      8443,
		WebSocketEnabled: false,
		Enabled:          false,
	})
	if err != nil {
		t.Fatalf("update proxy host: %v", err)
	}
	if updated.Name != "Updated application" || updated.Enabled || len(updated.DomainNames) != 1 {
		t.Fatalf("unexpected updated host: %+v", updated)
	}

	_, err = db.CreateProxyHost(ctx, model.ProxyHost{
		Name:          "Duplicate domain",
		DomainNames:   []string{"new.example.com"},
		ForwardScheme: "http",
		ForwardHost:   "127.0.0.1",
		ForwardPort:   80,
		Enabled:       true,
	})
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected conflict error, got %v", err)
	}

	if err := db.DeleteProxyHost(ctx, host.ID); err != nil {
		t.Fatalf("delete proxy host: %v", err)
	}
	hosts, err = db.ListProxyHosts(ctx)
	if err != nil {
		t.Fatalf("list proxy hosts after delete: %v", err)
	}
	if len(hosts) != 0 {
		t.Fatalf("expected no proxy hosts, got %d", len(hosts))
	}
}

func TestSessionLifecycle(t *testing.T) {
	ctx := context.Background()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate database: %v", err)
	}
	if _, err := db.BootstrapAdmin(ctx, "admin@example.com", "secret-password", "Administrator"); err != nil {
		t.Fatalf("bootstrap administrator: %v", err)
	}

	user, err := db.UserByEmail(ctx, "admin@example.com")
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if err := db.CreateSession(ctx, "token-hash", user.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("create session: %v", err)
	}
	resolved, err := db.UserBySessionHash(ctx, "token-hash")
	if err != nil {
		t.Fatalf("resolve session: %v", err)
	}
	if resolved.ID != user.ID {
		t.Fatalf("resolved user %d does not match %d", resolved.ID, user.ID)
	}
	if err := db.DeleteSession(ctx, "token-hash"); err != nil {
		t.Fatalf("delete session: %v", err)
	}
	if _, err := db.UserBySessionHash(ctx, "token-hash"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected not found error, got %v", err)
	}
}
