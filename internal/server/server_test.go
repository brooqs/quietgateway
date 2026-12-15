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
	"testing"
	"time"

	"github.com/brooqs/npm-go/internal/nginx"
	"github.com/brooqs/npm-go/internal/server"
	"github.com/brooqs/npm-go/internal/store/sqlite"
)

func TestAuthenticatedProxyHostAPI(t *testing.T) {
	ctx := context.Background()
	database, err := sqlite.Open(t.TempDir())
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
	manager := nginx.New("nginx", "nginx.conf", t.TempDir(), false)
	app := server.New(server.Options{
		Store:      database,
		Nginx:      manager,
		Logger:     logger,
		SessionTTL: time.Hour,
	})
	httpServer := httptest.NewServer(app.Handler())
	t.Cleanup(httpServer.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	client := &http.Client{Jar: jar}

	unauthorized, err := client.Get(httpServer.URL + "/api/proxy-hosts")
	if err != nil {
		t.Fatalf("get unauthorized proxy hosts: %v", err)
	}
	unauthorized.Body.Close()
	if unauthorized.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected unauthorized status, got %d", unauthorized.StatusCode)
	}

	loginBody := bytes.NewBufferString(`{"email":"admin@example.com","password":"secret-password"}`)
	login, err := client.Post(httpServer.URL+"/api/auth/login", "application/json", loginBody)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	defer login.Body.Close()
	if login.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(login.Body)
		t.Fatalf("expected login success, got %d: %s", login.StatusCode, body)
	}

	hostBody := bytes.NewBufferString(`{
		"name":"Example application",
		"domainNames":["app.example.com"],
		"forwardScheme":"http",
		"forwardHost":"127.0.0.1",
		"forwardPort":8080,
		"websocketEnabled":true,
		"enabled":true
	}`)
	create, err := client.Post(httpServer.URL+"/api/proxy-hosts", "application/json", hostBody)
	if err != nil {
		t.Fatalf("create proxy host: %v", err)
	}
	defer create.Body.Close()
	if create.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(create.Body)
		t.Fatalf("expected proxy host creation, got %d: %s", create.StatusCode, body)
	}

	list, err := client.Get(httpServer.URL + "/api/proxy-hosts")
	if err != nil {
		t.Fatalf("list proxy hosts: %v", err)
	}
	defer list.Body.Close()
	var payload struct {
		Items []struct {
			ID          int64    `json:"id"`
			DomainNames []string `json:"domainNames"`
		} `json:"items"`
	}
	if err := json.NewDecoder(list.Body).Decode(&payload); err != nil {
		t.Fatalf("decode proxy host list: %v", err)
	}
	if len(payload.Items) != 1 || payload.Items[0].ID == 0 {
		t.Fatalf("unexpected proxy host list: %+v", payload)
	}
}

func TestRejectsCrossOriginStateChange(t *testing.T) {
	ctx := context.Background()
	database, err := sqlite.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	if err := database.Migrate(ctx); err != nil {
		t.Fatalf("migrate database: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	app := server.New(server.Options{Store: database, Logger: logger, SessionTTL: time.Hour})
	httpServer := httptest.NewServer(app.Handler())
	t.Cleanup(httpServer.Close)

	request, err := http.NewRequest(http.MethodPost, httpServer.URL+"/api/auth/login", bytes.NewBufferString(`{}`))
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://attacker.example")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("send request: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("expected forbidden status, got %d", response.StatusCode)
	}
}

func TestServesEmbeddedUI(t *testing.T) {
	ctx := context.Background()
	database, err := sqlite.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	if err := database.Migrate(ctx); err != nil {
		t.Fatalf("migrate database: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	app := server.New(server.Options{Store: database, Logger: logger, SessionTTL: time.Hour})
	httpServer := httptest.NewServer(app.Handler())
	t.Cleanup(httpServer.Close)

	response, err := http.Get(httpServer.URL + "/")
	if err != nil {
		t.Fatalf("get UI: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read UI: %v", err)
	}
	if response.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("npm-go")) {
		t.Fatalf("embedded UI was not served correctly: status=%d", response.StatusCode)
	}
}
