package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/brooqs/quietgateway/internal/certificate"
	"github.com/brooqs/quietgateway/internal/nginx"
	"github.com/brooqs/quietgateway/internal/server"
	"github.com/brooqs/quietgateway/internal/settings"
	"github.com/brooqs/quietgateway/internal/store/sqlite"
)

type fakeConfigurableIssuer struct {
	configured  bool
	token       string
	staging     bool
	resolvers   []string
	configCalls int
}

func (f *fakeConfigurableIssuer) Obtain(context.Context, []string, string) (certificate.Bundle, error) {
	return certificate.Bundle{}, certificate.ErrProviderNotConfigured
}

func (f *fakeConfigurableIssuer) Configured() bool {
	return f.configured
}

func (f *fakeConfigurableIssuer) Configure(token string, staging bool, resolvers []string) {
	f.configCalls++
	f.token = token
	f.staging = staging
	f.resolvers = append([]string(nil), resolvers...)
	f.configured = token != ""
}

func setupSettingsTestServer(t *testing.T) (string, *http.Client, string, *fakeConfigurableIssuer) {
	t.Helper()
	ctx := context.Background()
	dataDir := t.TempDir()
	database, err := sqlite.Open(dataDir)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	if err := database.Migrate(ctx); err != nil {
		t.Fatalf("migrate database: %v", err)
	}
	if _, err := database.BootstrapAdmin(ctx, "admin@example.com", "secret-password", "Administrator"); err != nil {
		t.Fatalf("bootstrap administrator: %v", err)
	}
	defaults := settings.Defaults{
		ACMEEmail:          "admin@example.com",
		ACMEStaging:        false,
		ACMEDNSResolvers:   []string{"1.1.1.1:53", "8.8.8.8:53"},
		CloudflareAPIToken: "env-token",
	}
	loaded, err := settings.Load(ctx, database, dataDir, defaults)
	if err != nil {
		t.Fatalf("load settings: %v", err)
	}
	issuer := &fakeConfigurableIssuer{configured: loaded.CloudflareToken != ""}
	issuer.Configure(loaded.CloudflareToken, loaded.ACMEStaging, loaded.ACMEDNSResolvers)
	issuer.configCalls = 0
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	manager := nginx.New("nginx", "nginx.conf", filepath.Join(t.TempDir(), "conf.d"), false)
	app := server.New(server.Options{
		Store:             database,
		Nginx:             manager,
		Logger:            logger,
		SessionTTL:        time.Hour,
		DataDir:           dataDir,
		CertificateIssuer: issuer,
		Settings:          loaded,
		SettingsDefaults:  defaults,
		Version:           "test-version",
	})
	httpServer := httptest.NewServer(app.Handler())
	t.Cleanup(httpServer.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	client := &http.Client{Jar: jar}
	login, err := client.Post(httpServer.URL+"/api/auth/login", "application/json", bytes.NewBufferString(`{"email":"admin@example.com","password":"secret-password"}`))
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	login.Body.Close()
	if login.StatusCode != http.StatusOK {
		t.Fatalf("expected login success, got %d", login.StatusCode)
	}
	change, err := client.Post(httpServer.URL+"/api/auth/password", "application/json", bytes.NewBufferString(`{"currentPassword":"secret-password","newPassword":"a-new-secure-password"}`))
	if err != nil {
		t.Fatalf("change password: %v", err)
	}
	change.Body.Close()
	if change.StatusCode != http.StatusOK {
		t.Fatalf("expected password change success, got %d", change.StatusCode)
	}
	return httpServer.URL, client, dataDir, issuer
}

func TestSettingsAPIUpdatesRuntimeAndPersists(t *testing.T) {
	baseURL, client, dataDir, issuer := setupSettingsTestServer(t)
	response, body := doJSONRequest(t, client, http.MethodGet, baseURL+"/api/settings", "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("get settings: status=%d body=%s", response.StatusCode, body)
	}
	var initial struct {
		Settings settings.Values `json:"settings"`
		System   map[string]any  `json:"system"`
	}
	if err := json.Unmarshal(body, &initial); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	if initial.Settings.ACMEEmail != "admin@example.com" || !initial.Settings.CloudflareTokenConfigured || initial.Settings.CloudflareTokenSource != settings.TokenSourceEnvironment {
		t.Fatalf("unexpected initial settings: %+v", initial.Settings)
	}
	if initial.System["version"] != "test-version" || initial.System["nginxManaged"] != false {
		t.Fatalf("unexpected system info: %+v", initial.System)
	}
	if bytes.Contains(body, []byte("env-token")) {
		t.Fatalf("settings response leaked environment token: %s", body)
	}

	update := `{
		"acmeEmail":"acme@example.com",
		"acmeStaging":true,
		"acmeDnsResolvers":["9.9.9.9:53","149.112.112.112:53"],
		"cloudflareApiToken":"stored-panel-token"
	}`
	response, body = doJSONRequest(t, client, http.MethodPut, baseURL+"/api/settings", update)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("update settings: status=%d body=%s", response.StatusCode, body)
	}
	if bytes.Contains(body, []byte("stored-panel-token")) || bytes.Contains(body, []byte("env-token")) {
		t.Fatalf("update response leaked token: %s", body)
	}
	var updated struct {
		Settings settings.Values `json:"settings"`
	}
	if err := json.Unmarshal(body, &updated); err != nil {
		t.Fatalf("decode updated settings: %v", err)
	}
	if updated.Settings.ACMEEmail != "acme@example.com" || !updated.Settings.ACMEStaging || len(updated.Settings.ACMEDNSResolvers) != 2 {
		t.Fatalf("unexpected updated settings: %+v", updated.Settings)
	}
	if updated.Settings.CloudflareTokenSource != settings.TokenSourceStored || !updated.Settings.CloudflareTokenConfigured {
		t.Fatalf("unexpected token source after update: %+v", updated.Settings)
	}
	if issuer.configCalls != 1 || issuer.token != "stored-panel-token" || !issuer.staging || len(issuer.resolvers) != 2 {
		t.Fatalf("issuer was not reconfigured: %+v", issuer)
	}
	secretPath := filepath.Join(dataDir, "secrets", "cloudflare-api-token")
	secretInfo, err := os.Stat(secretPath)
	if err != nil || secretInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected stored secret with 0600 permissions, info=%+v err=%v", secretInfo, err)
	}

	response, body = doJSONRequest(t, client, http.MethodPut, baseURL+"/api/settings", `{"acmeEmail":"invalid"}`)
	if response.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected invalid email validation error, status=%d body=%s", response.StatusCode, body)
	}
	response, body = doJSONRequest(t, client, http.MethodPut, baseURL+"/api/settings", `{"acmeDnsResolvers":["not-a-resolver"]}`)
	if response.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected invalid resolver validation error, status=%d body=%s", response.StatusCode, body)
	}

	response, body = doJSONRequest(t, client, http.MethodPut, baseURL+"/api/settings", `{"clearCloudflareApiToken":true}`)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("clear stored token: status=%d body=%s", response.StatusCode, body)
	}
	if issuer.configCalls != 2 || issuer.token != "env-token" || !issuer.configured {
		t.Fatalf("issuer was not restored to environment token: %+v", issuer)
	}
	if _, err := os.Stat(secretPath); !os.IsNotExist(err) {
		t.Fatalf("expected stored secret to be removed, got %v", err)
	}
}
