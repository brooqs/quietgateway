package settings

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/brooqs/quietgateway/internal/store"
	"github.com/brooqs/quietgateway/internal/store/sqlite"
)

func openSettingsTestStore(t *testing.T) (store.Store, string) {
	t.Helper()
	dataDir := t.TempDir()
	database, err := sqlite.Open(dataDir)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	if err := database.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate database: %v", err)
	}
	return database, dataDir
}

func TestLoadDefaultsAndApplySettings(t *testing.T) {
	ctx := context.Background()
	database, dataDir := openSettingsTestStore(t)
	defaults := Defaults{
		ACMEEmail:          "admin@example.com",
		ACMEStaging:        false,
		ACMEDNSResolvers:   []string{"1.1.1.1:53", "8.8.8.8:53"},
		CloudflareAPIToken: "env-token",
	}
	loaded, err := Load(ctx, database, dataDir, defaults)
	if err != nil {
		t.Fatalf("load defaults: %v", err)
	}
	if loaded.ACMEEmail != "admin@example.com" || loaded.ACMEStaging || len(loaded.ACMEDNSResolvers) != 2 {
		t.Fatalf("unexpected default settings: %+v", loaded)
	}
	if loaded.CloudflareToken != "env-token" || !loaded.CloudflareTokenConfigured || loaded.CloudflareTokenSource != TokenSourceEnvironment {
		t.Fatalf("unexpected default token settings: %+v", loaded)
	}

	email := "Acme@Example.com"
	staging := true
	resolvers := []string{"9.9.9.9:53", "9.9.9.9:53", "149.112.112.112"}
	token := "stored-token"
	updated, err := Apply(ctx, database, dataDir, defaults, loaded, Update{
		ACMEEmail:          &email,
		ACMEStaging:        &staging,
		ACMEDNSResolvers:   &resolvers,
		CloudflareAPIToken: &token,
	})
	if err != nil {
		t.Fatalf("apply settings: %v", err)
	}
	if updated.ACMEEmail != "acme@example.com" || !updated.ACMEStaging || len(updated.ACMEDNSResolvers) != 2 {
		t.Fatalf("unexpected updated settings: %+v", updated)
	}
	if updated.CloudflareToken != "stored-token" || updated.CloudflareTokenSource != TokenSourceStored || !updated.CloudflareTokenConfigured {
		t.Fatalf("unexpected updated token settings: %+v", updated)
	}
	secretPath := filepath.Join(dataDir, "secrets", "cloudflare-api-token")
	info, err := os.Stat(secretPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected secret file with 0600 permissions, info=%+v err=%v", info, err)
	}
	secretContent, err := os.ReadFile(secretPath)
	if err != nil || string(secretContent) != "stored-token\n" {
		t.Fatalf("unexpected secret file content: %q err=%v", secretContent, err)
	}

	reloaded, err := Load(ctx, database, dataDir, defaults)
	if err != nil {
		t.Fatalf("reload settings: %v", err)
	}
	if reloaded.CloudflareToken != "stored-token" || reloaded.CloudflareTokenSource != TokenSourceStored || reloaded.ACMEEmail != "acme@example.com" || !reloaded.ACMEStaging {
		t.Fatalf("persisted settings were not reloaded: %+v", reloaded)
	}

	cleared, err := Apply(ctx, database, dataDir, defaults, reloaded, Update{ClearCloudflareToken: true})
	if err != nil {
		t.Fatalf("clear stored token: %v", err)
	}
	if cleared.CloudflareToken != "env-token" || cleared.CloudflareTokenSource != TokenSourceEnvironment || !cleared.CloudflareTokenConfigured {
		t.Fatalf("clear should fall back to environment token: %+v", cleared)
	}
	if _, err := os.Stat(secretPath); !os.IsNotExist(err) {
		t.Fatalf("expected secret file to be removed, got %v", err)
	}
}

func TestApplyValidatesSettings(t *testing.T) {
	ctx := context.Background()
	database, dataDir := openSettingsTestStore(t)
	defaults := Defaults{ACMEEmail: "admin@example.com", ACMEDNSResolvers: []string{"1.1.1.1:53"}}
	loaded, err := Load(ctx, database, dataDir, defaults)
	if err != nil {
		t.Fatalf("load defaults: %v", err)
	}

	badEmail := "not-an-email"
	if _, err := Apply(ctx, database, dataDir, defaults, loaded, Update{ACMEEmail: &badEmail}); !IsValidationError(err) {
		t.Fatalf("expected invalid email validation error, got %v", err)
	}
	badResolvers := []string{"not-a-resolver"}
	if _, err := Apply(ctx, database, dataDir, defaults, loaded, Update{ACMEDNSResolvers: &badResolvers}); !IsValidationError(err) {
		t.Fatalf("expected invalid resolver validation error, got %v", err)
	}
	emptyResolvers := []string{}
	if _, err := Apply(ctx, database, dataDir, defaults, loaded, Update{ACMEDNSResolvers: &emptyResolvers}); !IsValidationError(err) {
		t.Fatalf("expected empty resolver validation error, got %v", err)
	}
	badToken := "token with spaces"
	if _, err := Apply(ctx, database, dataDir, defaults, loaded, Update{CloudflareAPIToken: &badToken}); !IsValidationError(err) {
		t.Fatalf("expected invalid token validation error, got %v", err)
	}
	validToken := "token"
	if _, err := Apply(ctx, database, dataDir, defaults, loaded, Update{CloudflareAPIToken: &validToken, ClearCloudflareToken: true}); !IsValidationError(err) {
		t.Fatalf("expected set+clear conflict, got %v", err)
	}
}
