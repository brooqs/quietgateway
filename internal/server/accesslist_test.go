package server_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/brooqs/quietgateway/internal/model"
)

func TestAccessListAPIAndProxyHostAssignment(t *testing.T) {
	baseURL, client, dataDir := setupCertificateTestServer(t, nil)

	createBody := `{
		"name":"Office",
		"satisfyAny":true,
		"passAuth":false,
		"clients":[
			{"address":"10.0.0.0/8","directive":"allow"},
			{"address":"10.0.0.9","directive":"deny"}
		],
		"users":[{"username":"ops","password":"strong-basic-auth-password"}]
	}`
	response, body := doJSONRequest(t, client, http.MethodPost, baseURL+"/api/access-lists", createBody)
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("create access list: status=%d body=%s", response.StatusCode, body)
	}
	var createdPayload struct {
		AccessList model.AccessList `json:"accessList"`
	}
	if err := json.Unmarshal(body, &createdPayload); err != nil {
		t.Fatalf("decode created access list: %v", err)
	}
	created := createdPayload.AccessList
	if created.ID == 0 || created.Name != "Office" || !created.SatisfyAny || len(created.Clients) != 2 || len(created.Users) != 1 || created.Users[0].Username != "ops" {
		t.Fatalf("unexpected created access list: %+v", created)
	}
	if strings.Contains(string(body), "strong-basic-auth-password") || strings.Contains(string(body), "{SHA}") || strings.Contains(string(body), "passwordHash") {
		t.Fatalf("access list response leaked password information: %s", body)
	}
	authPath := filepath.Join(dataDir, "access-lists", strconv.FormatInt(created.ID, 10), "htpasswd")
	authContent, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatalf("read access list auth file: %v", err)
	}
	if !strings.HasPrefix(string(authContent), "ops:{SHA}") {
		t.Fatalf("unexpected auth file content: %q", authContent)
	}
	originalHash := strings.TrimSpace(strings.TrimPrefix(string(authContent), "ops:"))

	// Omitting a password for an existing user must preserve the stored hash.
	updateBody := `{
		"name":"Office updated",
		"satisfyAny":false,
		"passAuth":true,
		"clients":[{"address":"192.168.0.0/16","directive":"allow"}],
		"users":[{"username":"ops","password":""}]
	}`
	response, body = doJSONRequest(t, client, http.MethodPut, baseURL+"/api/access-lists/"+strconv.FormatInt(created.ID, 10), updateBody)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("update access list: status=%d body=%s", response.StatusCode, body)
	}
	authContent, err = os.ReadFile(authPath)
	if err != nil {
		t.Fatalf("read updated auth file: %v", err)
	}
	if string(authContent) != "ops:"+originalHash+"\n" {
		t.Fatalf("existing password hash was not preserved: %q", authContent)
	}

	// New users require a password.
	invalidUserBody := `{"name":"Office updated","clients":[],"users":[{"username":"newuser","password":""}]}`
	response, body = doJSONRequest(t, client, http.MethodPut, baseURL+"/api/access-lists/"+strconv.FormatInt(created.ID, 10), invalidUserBody)
	if response.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected missing password validation error, status=%d body=%s", response.StatusCode, body)
	}

	// Invalid client rule must be rejected.
	invalidClientBody := `{"name":"Bad","clients":[{"address":"not-a-network","directive":"allow"}],"users":[]}`
	response, body = doJSONRequest(t, client, http.MethodPost, baseURL+"/api/access-lists", invalidClientBody)
	if response.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected invalid client validation error, status=%d body=%s", response.StatusCode, body)
	}

	hostBody := bytes.NewBufferString(`{
		"name":"Protected host",
		"domainNames":["protected.example.com"],
		"forwardScheme":"http",
		"forwardHost":"127.0.0.1",
		"forwardPort":8080,
		"accessListId":` + strconv.FormatInt(created.ID, 10) + `
	}`)
	createHostResponse, err := client.Post(baseURL+"/api/proxy-hosts", "application/json", hostBody)
	if err != nil {
		t.Fatalf("create protected host: %v", err)
	}
	createHostBody, _ := io.ReadAll(createHostResponse.Body)
	createHostResponse.Body.Close()
	if createHostResponse.StatusCode != http.StatusCreated {
		t.Fatalf("create protected host: status=%d body=%s", createHostResponse.StatusCode, createHostBody)
	}
	var hostPayload struct {
		Host struct {
			ID           int64  `json:"id"`
			AccessListID *int64 `json:"accessListId"`
		} `json:"host"`
	}
	if err := json.Unmarshal(createHostBody, &hostPayload); err != nil {
		t.Fatalf("decode protected host: %v", err)
	}
	if hostPayload.Host.AccessListID == nil || *hostPayload.Host.AccessListID != created.ID {
		t.Fatalf("access list was not assigned to host: %+v", hostPayload.Host)
	}

	response, body = doJSONRequest(t, client, http.MethodDelete, baseURL+"/api/access-lists/"+strconv.FormatInt(created.ID, 10), "")
	if response.StatusCode != http.StatusConflict {
		t.Fatalf("expected in-use access list delete conflict, status=%d body=%s", response.StatusCode, body)
	}

	// Partial host update preserves the access list assignment.
	partialHost := `{"name":"Protected host","domainNames":["protected.example.com"],"forwardScheme":"http","forwardHost":"127.0.0.1","forwardPort":8080}`
	response, body = doJSONRequest(t, client, http.MethodPut, baseURL+"/api/proxy-hosts/"+strconv.FormatInt(hostPayload.Host.ID, 10), partialHost)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("partial host update: status=%d body=%s", response.StatusCode, body)
	}
	var updatedHost struct {
		Host struct {
			AccessListID *int64 `json:"accessListId"`
		} `json:"host"`
	}
	if err := json.Unmarshal(body, &updatedHost); err != nil {
		t.Fatalf("decode updated host: %v", err)
	}
	if updatedHost.Host.AccessListID == nil || *updatedHost.Host.AccessListID != created.ID {
		t.Fatalf("omitted accessListId was not preserved: %+v", updatedHost.Host)
	}

	// Clear assignment and delete the list.
	response, body = doJSONRequest(t, client, http.MethodPut, baseURL+"/api/proxy-hosts/"+strconv.FormatInt(hostPayload.Host.ID, 10), `{"name":"Protected host","domainNames":["protected.example.com"],"forwardScheme":"http","forwardHost":"127.0.0.1","forwardPort":8080,"accessListId":0}`)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("clear host access list: status=%d body=%s", response.StatusCode, body)
	}
	response, body = doJSONRequest(t, client, http.MethodDelete, baseURL+"/api/access-lists/"+strconv.FormatInt(created.ID, 10), "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("delete access list: status=%d body=%s", response.StatusCode, body)
	}
	if _, err := os.Stat(authPath); !os.IsNotExist(err) {
		t.Fatalf("expected access list auth file to be removed, got %v", err)
	}
}
