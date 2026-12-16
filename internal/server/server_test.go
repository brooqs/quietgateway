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
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/brooqs/quietgateway/internal/nginx"
	"github.com/brooqs/quietgateway/internal/server"
	"github.com/brooqs/quietgateway/internal/store/sqlite"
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
	var oldSessionToken string
	for _, cookie := range login.Cookies() {
		if cookie.Name == "npm_go_session" {
			oldSessionToken = cookie.Value
		}
	}
	if oldSessionToken == "" {
		t.Fatal("login did not return a session cookie")
	}

	blocked, err := client.Get(httpServer.URL + "/api/proxy-hosts")
	if err != nil {
		t.Fatalf("get proxy hosts before password change: %v", err)
	}
	blocked.Body.Close()
	if blocked.StatusCode != http.StatusPreconditionRequired {
		t.Fatalf("expected password change precondition, got %d", blocked.StatusCode)
	}

	passwordBody := bytes.NewBufferString(`{"currentPassword":"secret-password","newPassword":"a-new-secure-password"}`)
	passwordChange, err := client.Post(httpServer.URL+"/api/auth/password", "application/json", passwordBody)
	if err != nil {
		t.Fatalf("change password: %v", err)
	}
	passwordChange.Body.Close()
	if passwordChange.StatusCode != http.StatusOK {
		t.Fatalf("expected password change success, got %d", passwordChange.StatusCode)
	}

	oldSessionRequest, err := http.NewRequest(http.MethodGet, httpServer.URL+"/api/proxy-hosts", nil)
	if err != nil {
		t.Fatalf("create old-session request: %v", err)
	}
	oldSessionRequest.AddCookie(&http.Cookie{Name: "npm_go_session", Value: oldSessionToken})
	oldSessionResponse, err := http.DefaultClient.Do(oldSessionRequest)
	if err != nil {
		t.Fatalf("send old-session request: %v", err)
	}
	oldSessionResponse.Body.Close()
	if oldSessionResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected old session to be revoked, got %d", oldSessionResponse.StatusCode)
	}

	hostBody := bytes.NewBufferString(`{
		"name":"Example application",
		"domainNames":["app.example.com"],
		"forwardScheme":"http",
		"forwardHost":"127.0.0.1",
		"forwardPort":8080,
		"websocketEnabled":true,
		"enabled":true,
		"advancedConfig":"proxy_read_timeout 600s;",
		"customHeaders":[{"name":"X-Application","value":"quietgateway"}]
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
			ID             int64    `json:"id"`
			DomainNames    []string `json:"domainNames"`
			AdvancedConfig string   `json:"advancedConfig"`
			CustomHeaders  []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"customHeaders"`
		} `json:"items"`
	}
	if err := json.NewDecoder(list.Body).Decode(&payload); err != nil {
		t.Fatalf("decode proxy host list: %v", err)
	}
	if len(payload.Items) != 1 || payload.Items[0].ID == 0 {
		t.Fatalf("unexpected proxy host list: %+v", payload)
	}
	if payload.Items[0].AdvancedConfig != "proxy_read_timeout 600s;" || len(payload.Items[0].CustomHeaders) != 1 {
		t.Fatalf("advanced configuration was not returned: %+v", payload.Items[0])
	}

	partialUpdateBody := bytes.NewBufferString(`{
		"name":"Example application",
		"domainNames":["app.example.com"],
		"forwardScheme":"http",
		"forwardHost":"127.0.0.1",
		"forwardPort":8080
	}`)
	partialUpdateRequest, err := http.NewRequest(
		http.MethodPut,
		httpServer.URL+"/api/proxy-hosts/"+strconv.FormatInt(payload.Items[0].ID, 10),
		partialUpdateBody,
	)
	if err != nil {
		t.Fatalf("create partial update request: %v", err)
	}
	partialUpdateRequest.Header.Set("Content-Type", "application/json")
	partialUpdate, err := client.Do(partialUpdateRequest)
	if err != nil {
		t.Fatalf("partially update proxy host: %v", err)
	}
	defer partialUpdate.Body.Close()
	if partialUpdate.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(partialUpdate.Body)
		t.Fatalf("expected partial update success, got %d: %s", partialUpdate.StatusCode, body)
	}

	afterUpdate, err := client.Get(httpServer.URL + "/api/proxy-hosts")
	if err != nil {
		t.Fatalf("list proxy hosts after partial update: %v", err)
	}
	defer afterUpdate.Body.Close()
	var updatedPayload struct {
		Items []struct {
			AdvancedConfig   string `json:"advancedConfig"`
			WebSocketEnabled bool   `json:"websocketEnabled"`
			CustomHeaders    []struct {
				Name string `json:"name"`
			} `json:"customHeaders"`
		} `json:"items"`
	}
	if err := json.NewDecoder(afterUpdate.Body).Decode(&updatedPayload); err != nil {
		t.Fatalf("decode proxy host list after partial update: %v", err)
	}
	if len(updatedPayload.Items) != 1 || updatedPayload.Items[0].AdvancedConfig != "proxy_read_timeout 600s;" || len(updatedPayload.Items[0].CustomHeaders) != 1 {
		t.Fatalf("omitted advanced fields were not preserved: %+v", updatedPayload.Items)
	}
	if !updatedPayload.Items[0].WebSocketEnabled {
		t.Fatal("omitted websocketEnabled was not preserved")
	}
}

func TestInvalidNginxCandidateIsNotPersisted(t *testing.T) {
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
	manager := nginx.New(
		"/nonexistent/quietgateway-nginx-binary",
		filepath.Join(t.TempDir(), "nginx.conf"),
		t.TempDir(),
		true,
	)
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
	loginBody := bytes.NewBufferString(`{"email":"admin@example.com","password":"secret-password"}`)
	login, err := client.Post(httpServer.URL+"/api/auth/login", "application/json", loginBody)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	login.Body.Close()
	if login.StatusCode != http.StatusOK {
		t.Fatalf("expected login success, got %d", login.StatusCode)
	}
	passwordBody := bytes.NewBufferString(`{"currentPassword":"secret-password","newPassword":"a-new-secure-password"}`)
	passwordChange, err := client.Post(httpServer.URL+"/api/auth/password", "application/json", passwordBody)
	if err != nil {
		t.Fatalf("change password: %v", err)
	}
	passwordChange.Body.Close()
	if passwordChange.StatusCode != http.StatusOK {
		t.Fatalf("expected password change success, got %d", passwordChange.StatusCode)
	}

	hostBody := bytes.NewBufferString(`{
		"name":"Invalid nginx host",
		"domainNames":["invalid-nginx.example.com"],
		"forwardScheme":"http",
		"forwardHost":"127.0.0.1",
		"forwardPort":8080
	}`)
	create, err := client.Post(httpServer.URL+"/api/proxy-hosts", "application/json", hostBody)
	if err != nil {
		t.Fatalf("create proxy host: %v", err)
	}
	create.Body.Close()
	if create.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected nginx validation failure, got %d", create.StatusCode)
	}

	hosts, err := database.ListProxyHosts(ctx)
	if err != nil {
		t.Fatalf("list persisted proxy hosts: %v", err)
	}
	if len(hosts) != 0 {
		t.Fatalf("invalid nginx candidate was persisted: %+v", hosts)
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
	if response.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("QuietGateway")) {
		t.Fatalf("embedded UI was not served correctly: status=%d", response.StatusCode)
	}
}
