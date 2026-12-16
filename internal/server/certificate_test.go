package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brooqs/quietgateway/internal/certificate"
	"github.com/brooqs/quietgateway/internal/nginx"
	"github.com/brooqs/quietgateway/internal/server"
	"github.com/brooqs/quietgateway/internal/store/sqlite"
)

type fakeCertificateIssuer struct {
	mu       sync.Mutex
	calls    int
	domains  []string
	email    string
	err      error
	notAfter time.Time
}

func (f *fakeCertificateIssuer) Obtain(_ context.Context, domains []string, email string) (certificate.Bundle, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.domains = append([]string(nil), domains...)
	f.email = email
	if f.err != nil {
		return certificate.Bundle{}, f.err
	}
	now := time.Now().UTC()
	notAfter := f.notAfter
	if notAfter.IsZero() {
		notAfter = now.Add(90 * 24 * time.Hour)
	}
	return certificate.Bundle{
		CertificatePEM: []byte("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"),
		PrivateKeyPEM:  []byte("-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n"),
		NotBefore:      now.Add(-time.Hour),
		NotAfter:       notAfter,
	}, nil
}

func (f *fakeCertificateIssuer) setError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeCertificateIssuer) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func setupCertificateTestServer(t *testing.T, issuer certificate.Issuer) (string, *http.Client, string) {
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
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	manager := nginx.New("nginx", "nginx.conf", filepath.Join(t.TempDir(), "conf.d"), false)
	app := server.New(server.Options{
		Store:             database,
		Nginx:             manager,
		Logger:            logger,
		SessionTTL:        time.Hour,
		DataDir:           dataDir,
		CertificateIssuer: issuer,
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
	return httpServer.URL, client, dataDir
}

func doJSONRequest(t *testing.T, client *http.Client, method, url, body string) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = bytes.NewBufferString(body)
	}
	request, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("send request: %v", err)
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return response, payload
}

type certificatePayload struct {
	Certificate struct {
		ID        int64    `json:"id"`
		Name      string   `json:"name"`
		Domains   []string `json:"domains"`
		Status    string   `json:"status"`
		LastError string   `json:"lastError"`
	} `json:"certificate"`
	Items          []certificatePayloadCertificate `json:"items"`
	ACMEConfigured bool                            `json:"acmeConfigured"`
	Error          struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type certificatePayloadCertificate struct {
	ID        int64    `json:"id"`
	Name      string   `json:"name"`
	Domains   []string `json:"domains"`
	Status    string   `json:"status"`
	LastError string   `json:"lastError"`
}

type hostPayload struct {
	Host struct {
		ID            int64    `json:"id"`
		CertificateID *int64   `json:"certificateId"`
		ForceSSL      bool     `json:"forceSSL"`
		DomainNames   []string `json:"domainNames"`
	} `json:"host"`
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func TestCertificateLifecycleAndProxyHostTLS(t *testing.T) {
	issuer := &fakeCertificateIssuer{}
	baseURL, client, dataDir := setupCertificateTestServer(t, issuer)

	response, body := doJSONRequest(t, client, http.MethodGet, baseURL+"/api/certificates", "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("list certificates: status=%d body=%s", response.StatusCode, body)
	}
	var list certificatePayload
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("decode certificate list: %v", err)
	}
	if !list.ACMEConfigured {
		t.Fatal("expected configured ACME provider to be reported")
	}

	response, body = doJSONRequest(t, client, http.MethodPost, baseURL+"/api/certificates", `{
		"name":"Wildcard example",
		"domains":["*.Example.com","*.example.com"],
		"email":"Admin@Example.com"
	}`)
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("create certificate: status=%d body=%s", response.StatusCode, body)
	}
	var created certificatePayload
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("decode created certificate: %v", err)
	}
	certificateID := created.Certificate.ID
	if certificateID == 0 || created.Certificate.Status != certificate.StatusIssued {
		t.Fatalf("unexpected created certificate: %+v", created.Certificate)
	}
	if issuer.callCount() != 1 || len(issuer.domains) != 1 || issuer.domains[0] != "*.example.com" || issuer.email != "admin@example.com" {
		t.Fatalf("unexpected issuer call: calls=%d domains=%v email=%q", issuer.callCount(), issuer.domains, issuer.email)
	}
	certificateDir := filepath.Join(dataDir, "certificates", strconv.FormatInt(certificateID, 10))
	for _, name := range []string{"fullchain.pem", "privkey.pem"} {
		if _, err := os.Stat(filepath.Join(certificateDir, name)); err != nil {
			t.Fatalf("expected certificate file %s: %v", name, err)
		}
	}

	createHost := func(domain string, certID int64, forceSSL bool) (*http.Response, []byte) {
		payload, _ := json.Marshal(map[string]any{
			"name":             "TLS host",
			"domainNames":      []string{domain},
			"forwardScheme":    "http",
			"forwardHost":      "127.0.0.1",
			"forwardPort":      8080,
			"enabled":          true,
			"certificateId":    certID,
			"forceSSL":         forceSSL,
			"advancedConfig":   "",
			"customHeaders":    []any{},
			"websocketEnabled": false,
		})
		return doJSONRequest(t, client, http.MethodPost, baseURL+"/api/proxy-hosts", string(payload))
	}

	response, body = createHost("app.example.com", certificateID, true)
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("create TLS proxy host: status=%d body=%s", response.StatusCode, body)
	}
	var createdHost hostPayload
	if err := json.Unmarshal(body, &createdHost); err != nil {
		t.Fatalf("decode created host: %v", err)
	}
	hostID := createdHost.Host.ID
	if createdHost.Host.CertificateID == nil || *createdHost.Host.CertificateID != certificateID || !createdHost.Host.ForceSSL {
		t.Fatalf("certificate assignment missing from host response: %+v", createdHost.Host)
	}

	for _, domain := range []string{"example.com", "deep.app.example.com"} {
		response, body = createHost(domain, certificateID, true)
		if response.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("expected wildcard coverage rejection for %s, status=%d body=%s", domain, response.StatusCode, body)
		}
	}
	response, body = createHost("nocert.example.com", 0, true)
	if response.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected forceSSL without certificate rejection, status=%d body=%s", response.StatusCode, body)
	}

	partialUpdate := `{"name":"TLS host","domainNames":["app.example.com"],"forwardScheme":"http","forwardHost":"127.0.0.1","forwardPort":8080}`
	response, body = doJSONRequest(t, client, http.MethodPut, baseURL+"/api/proxy-hosts/"+strconv.FormatInt(hostID, 10), partialUpdate)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("partial TLS proxy host update: status=%d body=%s", response.StatusCode, body)
	}
	var updatedHost hostPayload
	if err := json.Unmarshal(body, &updatedHost); err != nil {
		t.Fatalf("decode updated host: %v", err)
	}
	if updatedHost.Host.CertificateID == nil || *updatedHost.Host.CertificateID != certificateID || !updatedHost.Host.ForceSSL {
		t.Fatalf("omitted certificate fields were not preserved: %+v", updatedHost.Host)
	}

	response, body = doJSONRequest(t, client, http.MethodDelete, baseURL+"/api/certificates/"+strconv.FormatInt(certificateID, 10), "")
	if response.StatusCode != http.StatusConflict {
		t.Fatalf("expected in-use certificate delete conflict, status=%d body=%s", response.StatusCode, body)
	}

	response, body = doJSONRequest(t, client, http.MethodPost, baseURL+"/api/certificates/"+strconv.FormatInt(certificateID, 10)+"/renew", "{}")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("renew certificate: status=%d body=%s", response.StatusCode, body)
	}
	if issuer.callCount() != 2 {
		t.Fatalf("expected renewal to invoke issuer, calls=%d", issuer.callCount())
	}
	issuer.setError(errors.New("cloudflare DNS validation failed"))
	response, body = doJSONRequest(t, client, http.MethodPost, baseURL+"/api/certificates/"+strconv.FormatInt(certificateID, 10)+"/renew", "{}")
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected renewal failure, status=%d body=%s", response.StatusCode, body)
	}
	response, body = doJSONRequest(t, client, http.MethodGet, baseURL+"/api/certificates/"+strconv.FormatInt(certificateID, 10), "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("get certificate after failed renewal: status=%d body=%s", response.StatusCode, body)
	}
	var afterFailure certificatePayload
	if err := json.Unmarshal(body, &afterFailure); err != nil {
		t.Fatalf("decode certificate after failed renewal: %v", err)
	}
	if afterFailure.Certificate.Status != certificate.StatusIssued || !strings.Contains(afterFailure.Certificate.LastError, "validation failed") {
		t.Fatalf("expected existing certificate to remain issued with last error: %+v", afterFailure.Certificate)
	}

	response, body = doJSONRequest(t, client, http.MethodDelete, baseURL+"/api/proxy-hosts/"+strconv.FormatInt(hostID, 10), "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("delete TLS proxy host: status=%d body=%s", response.StatusCode, body)
	}
	response, body = doJSONRequest(t, client, http.MethodDelete, baseURL+"/api/certificates/"+strconv.FormatInt(certificateID, 10), "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("delete unused certificate: status=%d body=%s", response.StatusCode, body)
	}
	if _, err := os.Stat(certificateDir); !os.IsNotExist(err) {
		t.Fatalf("expected certificate files to be removed, got %v", err)
	}
}

func TestCertificateIssuanceRequiresConfiguredProviderAndRecordsFailures(t *testing.T) {
	baseURL, client, _ := setupCertificateTestServer(t, nil)
	response, body := doJSONRequest(t, client, http.MethodPost, baseURL+"/api/certificates", `{"name":"No provider","domains":["example.com"],"email":"admin@example.com"}`)
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected unconfigured provider rejection, status=%d body=%s", response.StatusCode, body)
	}

	issuer := &fakeCertificateIssuer{err: errors.New("provider outage")}
	baseURL, client, _ = setupCertificateTestServer(t, issuer)
	response, body = doJSONRequest(t, client, http.MethodPost, baseURL+"/api/certificates", `{"name":"Failing cert","domains":["*.example.com"],"email":"admin@example.com"}`)
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected issuance failure, status=%d body=%s", response.StatusCode, body)
	}
	response, body = doJSONRequest(t, client, http.MethodGet, baseURL+"/api/certificates", "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("list failed certificates: status=%d body=%s", response.StatusCode, body)
	}
	var list certificatePayload
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("decode failed certificate list: %v", err)
	}
	if len(list.Items) != 1 || list.Items[0].Status != certificate.StatusError || !strings.Contains(list.Items[0].LastError, "provider outage") {
		t.Fatalf("expected failed certificate record, got %+v", list.Items)
	}
}
