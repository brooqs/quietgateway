package server_test

import (
	"encoding/json"
	"net/http"
	"testing"
)

type dashboardTestResponse struct {
	Version string `json:"version"`
	Hub     struct {
		Hostname string `json:"hostname"`
		CPUCount int    `json:"cpuCount"`
	} `json:"hub"`
	Summary struct {
		ProxyHosts       int `json:"proxyHosts"`
		ActiveProxyHosts int `json:"activeProxyHosts"`
		LocalProxyHosts  int `json:"localProxyHosts"`
		EdgeProxyHosts   int `json:"edgeProxyHosts"`
		Certificates     int `json:"certificates"`
		AccessLists      int `json:"accessLists"`
		EdgeNodes        int `json:"edgeNodes"`
	} `json:"summary"`
	Services []struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	} `json:"services"`
	Nodes        []any `json:"nodes"`
	Certificates []any `json:"certificates"`
	Alerts       []any `json:"alerts"`
}

func TestDashboardAPIReportsHubSummaryAndServices(t *testing.T) {
	baseURL, client, _, _ := setupSettingsTestServer(t)

	unauthorized, err := http.Get(baseURL + "/api/dashboard")
	if err != nil {
		t.Fatalf("get unauthenticated dashboard: %v", err)
	}
	unauthorized.Body.Close()
	if unauthorized.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected unauthenticated dashboard to be 401, got %d", unauthorized.StatusCode)
	}

	response, body := doJSONRequest(t, client, http.MethodGet, baseURL+"/api/dashboard", "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("get dashboard: status=%d body=%s", response.StatusCode, body)
	}
	var initial dashboardTestResponse
	if err := json.Unmarshal(body, &initial); err != nil {
		t.Fatalf("decode dashboard: %v", err)
	}
	if initial.Version != "test-version" {
		t.Fatalf("dashboard version = %q", initial.Version)
	}
	if initial.Hub.CPUCount < 1 {
		t.Fatalf("dashboard hub CPU count = %d", initial.Hub.CPUCount)
	}
	if initial.Summary.ProxyHosts != 0 || initial.Summary.EdgeNodes != 0 {
		t.Fatalf("unexpected initial dashboard summary: %+v", initial.Summary)
	}
	if len(initial.Services) == 0 || initial.Services[0].ID != "nginx" {
		t.Fatalf("expected nginx service in dashboard, got %+v", initial.Services)
	}
	if initial.Nodes == nil || initial.Certificates == nil || initial.Alerts == nil {
		t.Fatalf("dashboard collections must be arrays, got %s", body)
	}

	create, createBody := doJSONRequest(t, client, http.MethodPost, baseURL+"/api/proxy-hosts", `{
		"name":"Example",
		"domainNames":["app.example.com"],
		"forwardScheme":"http",
		"forwardHost":"127.0.0.1",
		"forwardPort":8080,
		"enabled":true
	}`)
	if create.StatusCode != http.StatusCreated {
		t.Fatalf("create proxy host: status=%d body=%s", create.StatusCode, createBody)
	}

	response, body = doJSONRequest(t, client, http.MethodGet, baseURL+"/api/dashboard", "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("get dashboard after create: status=%d body=%s", response.StatusCode, body)
	}
	var updated dashboardTestResponse
	if err := json.Unmarshal(body, &updated); err != nil {
		t.Fatalf("decode updated dashboard: %v", err)
	}
	if updated.Summary.ProxyHosts != 1 || updated.Summary.ActiveProxyHosts != 1 || updated.Summary.LocalProxyHosts != 1 || updated.Summary.EdgeProxyHosts != 0 {
		t.Fatalf("unexpected updated dashboard summary: %+v", updated.Summary)
	}

	response, body = doJSONRequest(t, client, http.MethodGet, baseURL+"/api/dashboard/history?target=hub&hours=24", "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("get hub history: status=%d body=%s", response.StatusCode, body)
	}
	var history struct {
		Target string `json:"target"`
		Name   string `json:"name"`
		Hours  int    `json:"hours"`
		Points []any  `json:"points"`
	}
	if err := json.Unmarshal(body, &history); err != nil {
		t.Fatalf("decode history: %v", err)
	}
	if history.Target != "hub" || history.Hours != 24 || history.Points == nil {
		t.Fatalf("unexpected hub history response: %+v", history)
	}
	response, _ = doJSONRequest(t, client, http.MethodGet, baseURL+"/api/dashboard/history?target=999&hours=24", "")
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("expected unknown history target 404, got %d", response.StatusCode)
	}
	response, _ = doJSONRequest(t, client, http.MethodGet, baseURL+"/api/dashboard/history?target=hub&hours=999", "")
	if response.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected invalid history hours 422, got %d", response.StatusCode)
	}
}
