package server_test

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/brooqs/quietgateway/internal/npmimport"
)

func createServerImportDatabase(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "database.sqlite")
	database, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open source database: %v", err)
	}
	defer database.Close()
	if _, err := database.Exec(`
CREATE TABLE proxy_host (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain_names TEXT NOT NULL,
    forward_scheme TEXT NOT NULL DEFAULT 'http',
    forward_host TEXT NOT NULL,
    forward_port INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    certificate_id INTEGER NOT NULL DEFAULT 0,
    ssl_forced INTEGER NOT NULL DEFAULT 0,
    allow_websocket_upgrade INTEGER NOT NULL DEFAULT 0,
    advanced_config TEXT NOT NULL DEFAULT '',
    is_deleted INTEGER NOT NULL DEFAULT 0
);
INSERT INTO proxy_host (id, domain_names, forward_scheme, forward_host, forward_port, enabled, allow_websocket_upgrade)
VALUES
    (1, '["one.example.com"]', 'http', '10.0.0.1', 8080, 1, 1),
    (2, '["two.example.com"]', 'http', '10.0.0.2', 8081, 1, 0);
INSERT INTO proxy_host (id, domain_names, forward_host, forward_port, is_deleted)
VALUES (3, '["deleted.example.com"]', '10.0.0.3', 8082, 1);`); err != nil {
		t.Fatalf("create source database: %v", err)
	}
	return path
}

func multipartImportBody(t *testing.T, sourcePath, hostIDs string) (*bytes.Buffer, string) {
	t.Helper()
	file, err := os.Open(sourcePath)
	if err != nil {
		t.Fatalf("open import fixture: %v", err)
	}
	defer file.Close()
	var buffer bytes.Buffer
	writer := multipart.NewWriter(&buffer)
	part, err := writer.CreateFormFile("file", "database.sqlite")
	if err != nil {
		t.Fatalf("create multipart file: %v", err)
	}
	if _, err := io.Copy(part, file); err != nil {
		t.Fatalf("copy multipart file: %v", err)
	}
	if hostIDs != "" {
		if err := writer.WriteField("hostIds", hostIDs); err != nil {
			t.Fatalf("write hostIds field: %v", err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close multipart body: %v", err)
	}
	return &buffer, writer.FormDataContentType()
}

func TestNPMImportPreviewAndSelectiveCommit(t *testing.T) {
	baseURL, client, _ := setupCertificateTestServer(t, nil)
	sourcePath := createServerImportDatabase(t)

	body, contentType := multipartImportBody(t, sourcePath, "")
	previewResponse, err := client.Post(baseURL+"/api/import-npm/preview", contentType, body)
	if err != nil {
		t.Fatalf("preview import: %v", err)
	}
	previewBody, err := io.ReadAll(previewResponse.Body)
	previewResponse.Body.Close()
	if err != nil {
		t.Fatalf("read preview response: %v", err)
	}
	if previewResponse.StatusCode != http.StatusOK {
		t.Fatalf("expected preview success, status=%d body=%s", previewResponse.StatusCode, previewBody)
	}
	var preview npmimport.Report
	if err := json.Unmarshal(previewBody, &preview); err != nil {
		t.Fatalf("decode preview: %v", err)
	}
	if preview.HostsScanned != 2 || len(preview.Hosts) != 2 || preview.HostsImported != 2 {
		t.Fatalf("unexpected preview report: %+v", preview)
	}
	if preview.Hosts[0].ID != 1 || !preview.Hosts[0].Importable || preview.Hosts[0].Name != "one.example.com" {
		t.Fatalf("unexpected first preview host: %+v", preview.Hosts[0])
	}
	response, bodyBytes := doJSONRequest(t, client, http.MethodGet, baseURL+"/api/proxy-hosts", "")
	if response.StatusCode != http.StatusOK || !bytes.Contains(bodyBytes, []byte(`"items":[]`)) {
		t.Fatalf("preview must not persist hosts: status=%d body=%s", response.StatusCode, bodyBytes)
	}

	// Empty selection is rejected before mutating anything.
	body, contentType = multipartImportBody(t, sourcePath, "[]")
	emptyResponse, err := client.Post(baseURL+"/api/import-npm/commit", contentType, body)
	if err != nil {
		t.Fatalf("empty selection commit: %v", err)
	}
	emptyResponse.Body.Close()
	if emptyResponse.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected empty selection validation error, got %d", emptyResponse.StatusCode)
	}

	// Select only the second host.
	body, contentType = multipartImportBody(t, sourcePath, "[2]")
	commitResponse, err := client.Post(baseURL+"/api/import-npm/commit", contentType, body)
	if err != nil {
		t.Fatalf("commit import: %v", err)
	}
	commitBody, err := io.ReadAll(commitResponse.Body)
	commitResponse.Body.Close()
	if err != nil {
		t.Fatalf("read commit response: %v", err)
	}
	if commitResponse.StatusCode != http.StatusOK {
		t.Fatalf("expected commit success, status=%d body=%s", commitResponse.StatusCode, commitBody)
	}
	var commitPayload struct {
		Report  npmimport.Report `json:"report"`
		Warning string           `json:"warning"`
	}
	if err := json.Unmarshal(commitBody, &commitPayload); err != nil {
		t.Fatalf("decode commit response: %v", err)
	}
	if commitPayload.Report.HostsImported != 1 || len(commitPayload.Report.Hosts) != 1 || commitPayload.Report.Hosts[0].ID != 2 {
		t.Fatalf("unexpected commit report: %+v", commitPayload)
	}

	response, bodyBytes = doJSONRequest(t, client, http.MethodGet, baseURL+"/api/proxy-hosts", "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("list hosts after import: status=%d body=%s", response.StatusCode, bodyBytes)
	}
	var hosts struct {
		Items []struct {
			Name             string   `json:"name"`
			DomainNames      []string `json:"domainNames"`
			ForwardHost      string   `json:"forwardHost"`
			ForwardPort      int      `json:"forwardPort"`
			WebSocketEnabled bool     `json:"websocketEnabled"`
		} `json:"items"`
	}
	if err := json.Unmarshal(bodyBytes, &hosts); err != nil {
		t.Fatalf("decode hosts: %v", err)
	}
	if len(hosts.Items) != 1 || hosts.Items[0].Name != "two.example.com" || hosts.Items[0].ForwardHost != "10.0.0.2" || hosts.Items[0].ForwardPort != 8081 {
		t.Fatalf("only selected host should be imported: %+v", hosts.Items)
	}
}

func TestNPMImportRejectsInvalidUploads(t *testing.T) {
	baseURL, client, _ := setupCertificateTestServer(t, nil)

	response, err := client.Post(baseURL+"/api/import-npm/preview", "application/json", bytes.NewBufferString(`{}`))
	if err != nil {
		t.Fatalf("invalid content type request: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected bad content type rejection, got %d", response.StatusCode)
	}

	invalidPath := filepath.Join(t.TempDir(), "not.sqlite")
	if err := os.WriteFile(invalidPath, []byte("not a sqlite database"), 0o600); err != nil {
		t.Fatalf("write invalid database: %v", err)
	}
	body, contentType := multipartImportBody(t, invalidPath, "")
	response, err = client.Post(baseURL+"/api/import-npm/preview", contentType, body)
	if err != nil {
		t.Fatalf("invalid database preview: %v", err)
	}
	invalidBody, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected invalid database import error, status=%d body=%s", response.StatusCode, invalidBody)
	}
}
