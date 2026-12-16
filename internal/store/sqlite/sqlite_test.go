package sqlite

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/store"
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
		AdvancedConfig:   "proxy_read_timeout 600s;",
		CustomHeaders: []model.ProxyHeader{
			{Name: "X-Application", Value: "quietgateway"},
		},
	})
	if err != nil {
		t.Fatalf("create proxy host: %v", err)
	}
	if host.ID == 0 || len(host.DomainNames) != 2 {
		t.Fatalf("unexpected created host: %+v", host)
	}
	if host.AdvancedConfig != "proxy_read_timeout 600s;" || len(host.CustomHeaders) != 1 {
		t.Fatalf("advanced configuration was not persisted: %+v", host)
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

func TestMigrateAddsCertificateSchemaToExistingDatabase(t *testing.T) {
	ctx := context.Background()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.db.ExecContext(ctx, `
CREATE TABLE proxy_hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    forward_scheme TEXT NOT NULL,
    forward_host TEXT NOT NULL,
    forward_port INTEGER NOT NULL,
    websocket_enabled INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    advanced_config TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE proxy_host_domains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proxy_host_id INTEGER NOT NULL REFERENCES proxy_hosts(id) ON DELETE CASCADE,
    domain TEXT NOT NULL UNIQUE COLLATE NOCASE
);
CREATE TABLE proxy_host_headers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proxy_host_id INTEGER NOT NULL REFERENCES proxy_hosts(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    value TEXT NOT NULL,
    position INTEGER NOT NULL DEFAULT 0
);`); err != nil {
		t.Fatalf("create old schema: %v", err)
	}
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate old database: %v", err)
	}
	certificate, err := db.CreateCertificate(ctx, model.Certificate{
		Name:     "Migrated certificate",
		Domains:  []string{"*.example.com"},
		Email:    "admin@example.com",
		Provider: "cloudflare",
		Status:   "issued",
	})
	if err != nil {
		t.Fatalf("create certificate after migration: %v", err)
	}
	certificateID := certificate.ID
	host, err := db.CreateProxyHost(ctx, model.ProxyHost{
		Name:          "Migrated host",
		DomainNames:   []string{"app.example.com"},
		ForwardScheme: "http",
		ForwardHost:   "127.0.0.1",
		ForwardPort:   8080,
		Enabled:       true,
		CertificateID: &certificateID,
		ForceSSL:      true,
	})
	if err != nil {
		t.Fatalf("create proxy host after migration: %v", err)
	}
	if host.CertificateID == nil || *host.CertificateID != certificateID || !host.ForceSSL {
		t.Fatalf("migrated proxy host certificate fields missing: %+v", host)
	}
}

func TestAccessListLifecycleAndProxyHostAssignment(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	db, err := Open(dataDir)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate database: %v", err)
	}

	hash := "{SHA}abcdefghijklmnopqrstuvwxyz0123456789="
	created, err := db.CreateAccessList(ctx, model.AccessList{
		Name:       "Office",
		SatisfyAny: true,
		PassAuth:   false,
		Clients: []model.AccessListClient{
			{Address: "10.0.0.0/8", Directive: "allow"},
			{Address: "10.0.0.9", Directive: "deny"},
		},
		Users: []model.AccessListUser{{Username: "ops", PasswordHash: hash}},
	})
	if err != nil {
		t.Fatalf("create access list: %v", err)
	}
	if created.ID == 0 || len(created.Clients) != 2 || len(created.Users) != 1 || !created.SatisfyAny {
		t.Fatalf("unexpected created access list: %+v", created)
	}
	if !strings.HasPrefix(created.AuthFilePath, dataDir) || !strings.HasSuffix(created.AuthFilePath, "htpasswd") {
		t.Fatalf("unexpected access list auth path: %q", created.AuthFilePath)
	}

	updated, err := db.UpdateAccessList(ctx, model.AccessList{
		ID:         created.ID,
		Name:       "Office updated",
		SatisfyAny: false,
		PassAuth:   true,
		Clients:    []model.AccessListClient{{Address: "192.168.0.0/16", Directive: "allow"}},
		Users:      []model.AccessListUser{{Username: "ops", PasswordHash: hash}},
	})
	if err != nil {
		t.Fatalf("update access list: %v", err)
	}
	if updated.Name != "Office updated" || updated.SatisfyAny || !updated.PassAuth || len(updated.Clients) != 1 {
		t.Fatalf("unexpected updated access list: %+v", updated)
	}

	accessListID := updated.ID
	host, err := db.CreateProxyHost(ctx, model.ProxyHost{
		Name:          "Protected host",
		DomainNames:   []string{"protected.example.com"},
		ForwardScheme: "http",
		ForwardHost:   "127.0.0.1",
		ForwardPort:   8080,
		Enabled:       true,
		AccessListID:  &accessListID,
	})
	if err != nil {
		t.Fatalf("create protected proxy host: %v", err)
	}
	if host.AccessListID == nil || *host.AccessListID != accessListID || host.AccessList == nil || host.AccessList.Name != "Office updated" {
		t.Fatalf("access list was not attached to proxy host: %+v", host)
	}
	if len(host.AccessList.Clients) != 1 || host.AccessList.AuthFilePath == "" {
		t.Fatalf("access list details were not loaded for proxy host: %+v", host.AccessList)
	}

	if err := db.DeleteAccessList(ctx, created.ID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected access list in-use conflict, got %v", err)
	}
	host.AccessListID = nil
	host.AccessList = nil
	if _, err := db.UpdateProxyHost(ctx, host); err != nil {
		t.Fatalf("detach access list from proxy host: %v", err)
	}
	if err := db.DeleteAccessList(ctx, created.ID); err != nil {
		t.Fatalf("delete access list: %v", err)
	}
	if _, err := db.AccessListByID(ctx, created.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected deleted access list to be missing, got %v", err)
	}
	lists, err := db.ListAccessLists(ctx)
	if err != nil || len(lists) != 0 {
		t.Fatalf("expected no access lists, got %+v err=%v", lists, err)
	}
}

func TestCertificateLifecycleAndProxyHostAssignment(t *testing.T) {
	ctx := context.Background()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate database: %v", err)
	}

	created, err := db.CreateCertificate(ctx, model.Certificate{
		Name:     "Wildcard example",
		Domains:  []string{"*.example.com", "example.com"},
		Email:    "admin@example.com",
		Provider: "cloudflare",
		Status:   "pending",
	})
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	if created.ID == 0 || len(created.Domains) != 2 || created.Status != "pending" {
		t.Fatalf("unexpected created certificate: %+v", created)
	}
	notBefore := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	notAfter := time.Now().UTC().Add(60 * 24 * time.Hour).Truncate(time.Second)
	created.Status = "issued"
	created.CertificatePath = "/var/lib/quietgateway/certificates/1/fullchain.pem"
	created.PrivateKeyPath = "/var/lib/quietgateway/certificates/1/privkey.pem"
	created.NotBefore = &notBefore
	created.NotAfter = &notAfter
	updated, err := db.UpdateCertificate(ctx, created)
	if err != nil {
		t.Fatalf("update certificate: %v", err)
	}
	if updated.Status != "issued" || updated.NotAfter == nil || !updated.NotAfter.Equal(notAfter) {
		t.Fatalf("unexpected updated certificate: %+v", updated)
	}

	certificateID := updated.ID
	host, err := db.CreateProxyHost(ctx, model.ProxyHost{
		Name:           "TLS host",
		DomainNames:    []string{"app.example.com"},
		ForwardScheme:  "http",
		ForwardHost:    "127.0.0.1",
		ForwardPort:    8080,
		Enabled:        true,
		CertificateID:  &certificateID,
		ForceSSL:       true,
		AdvancedConfig: "",
		CustomHeaders:  nil,
	})
	if err != nil {
		t.Fatalf("create TLS proxy host: %v", err)
	}
	if host.CertificateID == nil || *host.CertificateID != certificateID || !host.ForceSSL {
		t.Fatalf("certificate assignment was not persisted: %+v", host)
	}
	if host.SSLCertificatePath != created.CertificatePath || host.SSLPrivateKeyPath != created.PrivateKeyPath {
		t.Fatalf("certificate paths were not joined: %+v", host)
	}
	listed, err := db.ListProxyHosts(ctx)
	if err != nil {
		t.Fatalf("list proxy hosts with certificate: %v", err)
	}
	if len(listed) != 1 || listed[0].CertificateID == nil || !listed[0].ForceSSL {
		t.Fatalf("certificate assignment missing from list: %+v", listed)
	}

	if err := db.DeleteCertificate(ctx, created.ID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected certificate in use conflict, got %v", err)
	}
	host.CertificateID = nil
	host.ForceSSL = false
	if _, err := db.UpdateProxyHost(ctx, host); err != nil {
		t.Fatalf("detach certificate from host: %v", err)
	}
	if err := db.DeleteCertificate(ctx, created.ID); err != nil {
		t.Fatalf("delete unused certificate: %v", err)
	}
	if _, err := db.CertificateByID(ctx, created.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected deleted certificate to be missing, got %v", err)
	}

	due, err := db.CreateCertificate(ctx, model.Certificate{
		Name:     "Due certificate",
		Domains:  []string{"due.example.com"},
		Email:    "admin@example.com",
		Provider: "cloudflare",
		Status:   "issued",
		NotAfter: &notAfter,
	})
	if err != nil {
		t.Fatalf("create due certificate: %v", err)
	}
	dueList, err := db.ListDueCertificates(ctx, time.Now().UTC().Add(90*24*time.Hour))
	if err != nil {
		t.Fatalf("list due certificates: %v", err)
	}
	if len(dueList) != 1 || dueList[0].ID != due.ID {
		t.Fatalf("unexpected due certificates: %+v", dueList)
	}
	if list, err := db.ListDueCertificates(ctx, time.Now().UTC()); err != nil || len(list) != 0 {
		t.Fatalf("expected no certificates due now, got %+v err=%v", list, err)
	}
}

func TestOpenHandlesSpecialCharactersAndRestrictsPermissions(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "question?dir")
	db, err := Open(directory)
	if err != nil {
		t.Fatalf("open database with special-character path: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	databasePath := filepath.Join(directory, "quietgateway.db")
	info, err := os.Stat(databasePath)
	if err != nil {
		t.Fatalf("stat database: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected database permissions 0600, got %o", info.Mode().Perm())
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
	if !user.MustChangePassword {
		t.Fatal("new administrator must be required to change the initial password")
	}
	if err := db.CreateSession(ctx, "token-hash", user.ID, user.CredentialVersion, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("create session: %v", err)
	}
	if err := db.CreateSession(ctx, "other-token-hash", user.ID, user.CredentialVersion, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("create second session: %v", err)
	}
	if err := db.ChangePassword(ctx, user.ID, "new-password-hash", "token-hash", "rotated-token-hash", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("change password: %v", err)
	}
	resolved, err := db.UserBySessionHash(ctx, "rotated-token-hash")
	if err != nil {
		t.Fatalf("resolve session: %v", err)
	}
	if resolved.ID != user.ID {
		t.Fatalf("resolved user %d does not match %d", resolved.ID, user.ID)
	}
	if resolved.MustChangePassword {
		t.Fatal("password-change flag must be cleared after a password change")
	}
	if _, err := db.UserBySessionHash(ctx, "other-token-hash"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected other session to be revoked, got %v", err)
	}
	if _, err := db.UserBySessionHash(ctx, "token-hash"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected old session to be revoked, got %v", err)
	}
	if err := db.DeleteSession(ctx, "rotated-token-hash"); err != nil {
		t.Fatalf("delete session: %v", err)
	}
	if _, err := db.UserBySessionHash(ctx, "rotated-token-hash"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected not found error, got %v", err)
	}
	if err := db.ResetPassword(ctx, "admin@example.com", "reset-password-hash"); err != nil {
		t.Fatalf("reset password: %v", err)
	}
	resetUser, err := db.UserByEmail(ctx, "admin@example.com")
	if err != nil {
		t.Fatalf("get reset user: %v", err)
	}
	if !resetUser.MustChangePassword {
		t.Fatal("reset password must require a change after the next login")
	}
	if err := db.CreateSession(ctx, "stale-token-hash", user.ID, user.CredentialVersion, time.Now().Add(time.Hour)); !errors.Is(err, store.ErrCredentialsChanged) {
		t.Fatalf("expected stale credential version to be rejected, got %v", err)
	}
}
