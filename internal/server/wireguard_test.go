package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"io"
	"net/http/cookiejar"
	"net/http/httptest"

	"log/slog"

	"github.com/brooqs/quietgateway/internal/server"
	"github.com/brooqs/quietgateway/internal/store/sqlite"
	"github.com/brooqs/quietgateway/internal/wireguard"
)

func setupWireGuardTestServer(t *testing.T) (string, *http.Client, string, *wireguard.FakeBackend) {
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
	backend := wireguard.NewFakeBackend()
	service := wireguard.NewService(database, backend, dataDir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	app := server.New(server.Options{
		Store:      database,
		Logger:     logger,
		SessionTTL: time.Hour,
		DataDir:    dataDir,
		WireGuard:  service,
	})
	httpServer := httptest.NewServer(app.Handler())
	t.Cleanup(httpServer.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	client := &http.Client{Jar: jar}
	login, err := client.Post(httpServer.URL+"/api/auth/login", "application/json", strings.NewReader(`{"email":"admin@example.com","password":"secret-password"}`))
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	login.Body.Close()
	if login.StatusCode != http.StatusOK {
		t.Fatalf("expected login success, got %d", login.StatusCode)
	}
	change, err := client.Post(httpServer.URL+"/api/auth/password", "application/json", strings.NewReader(`{"currentPassword":"secret-password","newPassword":"a-new-secure-password"}`))
	if err != nil {
		t.Fatalf("change password: %v", err)
	}
	change.Body.Close()
	if change.StatusCode != http.StatusOK {
		t.Fatalf("expected password change success, got %d", change.StatusCode)
	}
	return httpServer.URL, client, dataDir, backend
}

func TestWireGuardAPIFlow(t *testing.T) {
	baseURL, client, dataDir, backend := setupWireGuardTestServer(t)

	// Defaults.
	response, body := doJSONRequest(t, client, http.MethodGet, baseURL+"/api/wireguard/config", "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("get config: status=%d body=%s", response.StatusCode, body)
	}
	var configPayload struct {
		Config struct {
			InterfaceName string `json:"interfaceName"`
			ListenPort    int    `json:"listenPort"`
			Enabled       bool   `json:"enabled"`
			PublicKey     string `json:"publicKey"`
			ServerAddress string `json:"serverAddress"`
		} `json:"config"`
		PlatformSupported bool `json:"platformSupported"`
	}
	if err := json.Unmarshal(body, &configPayload); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	if configPayload.Config.InterfaceName != "quietgateway0" || configPayload.Config.Enabled {
		t.Fatalf("unexpected defaults: %+v", configPayload.Config)
	}
	defLow, defHigh := wireguard.ListenPortBand()
	if configPayload.Config.ListenPort < defLow || configPayload.Config.ListenPort > defHigh {
		t.Fatalf("default listen port must be in non-ephemeral band %d-%d, got %d", defLow, defHigh, configPayload.Config.ListenPort)
	}
	if !configPayload.PlatformSupported {
		t.Fatal("fake backend must report platform support")
	}

	// Enabling the server generates keys and applies the interface.
	enableBody := `{
		"enabled": true,
		"listenPort": 21820,
		"subnetCidr": "10.253.0.0/24",
		"mtu": 1420,
		"dns": "10.253.0.1",
		"endpointHost": "vpn.example.com",
		"allowedNetworks": ["192.168.1.0/24", "10.0.0.0/8"]
	}`
	response, body = doJSONRequest(t, client, http.MethodPut, baseURL+"/api/wireguard/config", enableBody)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("enable config: status=%d body=%s", response.StatusCode, body)
	}
	if err := json.Unmarshal(body, &configPayload); err != nil {
		t.Fatalf("decode enabled config: %v", err)
	}
	if !configPayload.Config.Enabled {
		t.Fatal("config must be enabled after save")
	}
	if configPayload.Config.PublicKey == "" {
		t.Fatal("server public key must be generated")
	}
	if configPayload.Config.ServerAddress != "10.253.0.1" {
		t.Fatalf("expected server address 10.253.0.1, got %s", configPayload.Config.ServerAddress)
	}
	keyPath := filepath.Join(dataDir, "secrets", "wireguard-server.key")
	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("server key file must exist: %v", err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("server key file must be 0600, got %o", keyInfo.Mode().Perm())
	}
	if applied, _, _, lastKey, lastPeers := backend.Snapshot(); applied != 1 || lastKey == "" || len(lastPeers) != 0 {
		t.Fatalf("unexpected backend state: applied=%d lastKeyEmpty=%v peers=%d", applied, lastKey == "", len(lastPeers))
	}

	// The private key must never appear in API responses.
	if strings.Contains(string(body), keyContent(t, keyPath)) {
		t.Fatal("private key leaked in config response")
	}

	// Peer creation returns a one-time client configuration.
	createBody := `{"name":"laptop","note":"work laptop"}`
	response, body = doJSONRequest(t, client, http.MethodPost, baseURL+"/api/wireguard/peers", createBody)
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("create peer: status=%d body=%s", response.StatusCode, body)
	}
	var peerPayload struct {
		Peer struct {
			ID      int64  `json:"id"`
			Name    string `json:"name"`
			Address string `json:"address"`
		} `json:"peer"`
		ClientConfig string `json:"clientConfig"`
	}
	if err := json.Unmarshal(body, &peerPayload); err != nil {
		t.Fatalf("decode created peer: %v", err)
	}
	if peerPayload.Peer.Address != "10.253.0.2" {
		t.Fatalf("expected first peer address 10.253.0.2, got %s", peerPayload.Peer.Address)
	}
	for _, expected := range []string{"PrivateKey = ", "Address = 10.253.0.2/32", "Endpoint = vpn.example.com:21820", "AllowedIPs = 10.253.0.0/24, 192.168.1.0/24, 10.0.0.0/8"} {
		if !strings.Contains(peerPayload.ClientConfig, expected) {
			t.Fatalf("client config missing %q:\n%s", expected, peerPayload.ClientConfig)
		}
	}
	firstClientConfig := peerPayload.ClientConfig

	// The stored peer must not contain any client private key material.
	response, body = doJSONRequest(t, client, http.MethodGet, baseURL+"/api/wireguard/peers", "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("list peers: status=%d body=%s", response.StatusCode, body)
	}
	if strings.Contains(string(body), "PrivateKey") || strings.Contains(string(body), clientPrivateKeyOf(t, firstClientConfig)) {
		t.Fatal("peer list leaked private key material")
	}

	// Update metadata and disable.
	updateBody := `{"name":"laptop renamed","note":"","enabled":false}`
	response, body = doJSONRequest(t, client, http.MethodPut, baseURL+"/api/wireguard/peers/"+strconv.FormatInt(peerPayload.Peer.ID, 10), updateBody)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("update peer: status=%d body=%s", response.StatusCode, body)
	}
	var updatedPayload struct {
		Peer struct {
			Name    string `json:"name"`
			Enabled bool   `json:"enabled"`
		} `json:"peer"`
	}
	if err := json.Unmarshal(body, &updatedPayload); err != nil {
		t.Fatalf("decode updated peer: %v", err)
	}
	if updatedPayload.Peer.Name != "laptop renamed" || updatedPayload.Peer.Enabled {
		t.Fatalf("update mismatch: %+v", updatedPayload.Peer)
	}

	// Rotate produces a fresh one-time config and a new public key.
	response, body = doJSONRequest(t, client, http.MethodPost, baseURL+"/api/wireguard/peers/"+strconv.FormatInt(peerPayload.Peer.ID, 10)+"/rotate", "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("rotate peer: status=%d body=%s", response.StatusCode, body)
	}
	var rotatedPayload struct {
		Peer struct {
			PublicKey string `json:"publicKey"`
		} `json:"peer"`
		ClientConfig string `json:"clientConfig"`
	}
	if err := json.Unmarshal(body, &rotatedPayload); err != nil {
		t.Fatalf("decode rotated peer: %v", err)
	}
	if rotatedPayload.ClientConfig == firstClientConfig {
		t.Fatal("rotated client config must differ from the original")
	}

	// Delete.
	response, body = doJSONRequest(t, client, http.MethodDelete, baseURL+"/api/wireguard/peers/"+strconv.FormatInt(peerPayload.Peer.ID, 10), "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("delete peer: status=%d body=%s", response.StatusCode, body)
	}
	response, body = doJSONRequest(t, client, http.MethodGet, baseURL+"/api/wireguard/peers", "")
	var listPayload struct {
		Peers []struct {
			ID int64 `json:"id"`
		} `json:"peers"`
	}
	if err := json.Unmarshal(body, &listPayload); err != nil {
		t.Fatalf("decode peer list: %v", err)
	}
	if len(listPayload.Peers) != 0 {
		t.Fatalf("expected empty peer list, got %+v", listPayload.Peers)
	}
}

func TestWireGuardAPIRequiresService(t *testing.T) {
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
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	app := server.New(server.Options{Store: database, Logger: logger, SessionTTL: time.Hour, DataDir: dataDir})
	httpServer := httptest.NewServer(app.Handler())
	t.Cleanup(httpServer.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	client := &http.Client{Jar: jar}
	login, err := client.Post(httpServer.URL+"/api/auth/login", "application/json", strings.NewReader(`{"email":"admin@example.com","password":"secret-password"}`))
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	login.Body.Close()
	change, err := client.Post(httpServer.URL+"/api/auth/password", "application/json", strings.NewReader(`{"currentPassword":"secret-password","newPassword":"a-new-secure-password"}`))
	if err != nil {
		t.Fatalf("change password: %v", err)
	}
	change.Body.Close()

	response, body := doJSONRequest(t, client, http.MethodGet, httpServer.URL+"/api/wireguard/config", "")
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 without wireguard service, got %d body=%s", response.StatusCode, body)
	}
}

func TestWireGuardEnableWithOmittedListenPort(t *testing.T) {
	baseURL, client, _, _ := setupWireGuardTestServer(t)

	// The UI sends listenPort 0 when the field is blank; the handler must
	// fall back to the default port instead of failing validation.
	response, body := doJSONRequest(t, client, http.MethodPut, baseURL+"/api/wireguard/config", `{
		"enabled": true,
		"listenPort": 0,
		"subnetCidr": "10.253.0.0/24",
		"mtu": 1420
	}`)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("enable without listenPort: status=%d body=%s", response.StatusCode, body)
	}
	var payload struct {
		Config struct {
			Enabled    bool `json:"enabled"`
			ListenPort int  `json:"listenPort"`
		} `json:"config"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	defLow, defHigh := wireguard.ListenPortBand()
	if !payload.Config.Enabled || payload.Config.ListenPort < defLow || payload.Config.ListenPort > defHigh {
		t.Fatalf("expected enabled with generated port in %d-%d, got %+v", defLow, defHigh, payload.Config)
	}
	if err := wireguard.ValidateListenPort(payload.Config.ListenPort); err != nil {
		t.Fatalf("generated listen port invalid: %v", err)
	}
}

func TestWireGuardApplyFailureRevertsEnabled(t *testing.T) {
	baseURL, client, _, backend := setupWireGuardTestServer(t)

	backend.SetApplyError(fmt.Errorf("netlink unavailable"))
	response, body := doJSONRequest(t, client, http.MethodPut, baseURL+"/api/wireguard/config", `{
		"enabled": true,
		"listenPort": 21820,
		"subnetCidr": "10.253.0.0/24",
		"mtu": 1420,
		"endpointHost": "vpn.example.com"
	}`)
	if response.StatusCode == http.StatusOK {
		t.Fatalf("expected apply failure to surface, body=%s", body)
	}
	var configPayload struct {
		Config struct {
			Enabled bool `json:"enabled"`
		} `json:"config"`
	}
	// The stored configuration must not claim a running interface.
	response, body = doJSONRequest(t, client, http.MethodGet, baseURL+"/api/wireguard/config", "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("get config after failure: status=%d body=%s", response.StatusCode, body)
	}
	if err := json.Unmarshal(body, &configPayload); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	if configPayload.Config.Enabled {
		t.Fatal("config must revert to disabled after failed apply")
	}
}

func keyContent(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	return strings.TrimSpace(string(content))
}

func clientPrivateKeyOf(t *testing.T, clientConfig string) string {
	t.Helper()
	for _, line := range strings.Split(clientConfig, "\n") {
		if strings.HasPrefix(line, "PrivateKey = ") {
			return strings.TrimPrefix(line, "PrivateKey = ")
		}
	}
	t.Fatal("client config has no private key line")
	return ""
}
