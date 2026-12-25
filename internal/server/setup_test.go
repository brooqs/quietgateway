package server_test

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestSetupWizardStatePlanAndApply(t *testing.T) {
	baseURL, client, _, _ := setupSettingsTestServer(t)

	response, body := doJSONRequest(t, client, http.MethodGet, baseURL+"/api/setup/state", "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("get setup state: status=%d body=%s", response.StatusCode, body)
	}
	var initial struct {
		Completed bool `json:"completed"`
		Skipped   bool `json:"skipped"`
	}
	if err := json.Unmarshal(body, &initial); err != nil {
		t.Fatalf("decode initial setup state: %v", err)
	}
	if initial.Completed || initial.Skipped {
		t.Fatalf("fresh setup state must be incomplete: %+v", initial)
	}

	response, body = doJSONRequest(t, client, http.MethodGet, baseURL+"/api/setup/preflight", "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("get setup preflight: status=%d body=%s", response.StatusCode, body)
	}
	var preflight struct {
		Hostname     string `json:"hostname"`
		NetworkClass string `json:"networkClass"`
		Suggested    struct {
			Profile     string `json:"profile"`
			AdminAccess string `json:"adminAccess"`
		} `json:"suggested"`
		Interfaces []any `json:"interfaces"`
		Warnings   []any `json:"warnings"`
	}
	if err := json.Unmarshal(body, &preflight); err != nil {
		t.Fatalf("decode preflight: %v", err)
	}
	if preflight.NetworkClass == "" || preflight.Suggested.Profile == "" || preflight.Suggested.AdminAccess == "" {
		t.Fatalf("preflight missing suggestions: %+v", preflight)
	}
	if preflight.Interfaces == nil || preflight.Warnings == nil {
		t.Fatalf("preflight arrays must not be null: %s", body)
	}

	planPayload := `{
		"profile":"lab-cgnat",
		"adminAccess":"tailnet",
		"meshPlan":"existing-headscale",
		"labSubnet":"172.16.128.0/24",
		"firewallMode":"private",
		"allowedNetworks":["172.16.128.0/24"],
		"allowedInterfaces":["ens18","tailscale0"],
		"natInterface":"ppp0",
		"headscaleApiUrl":"http://100.64.0.6:8443",
		"headscaleLoginServer":"https://s.dhy.tr",
		"headscaleApiKey":"super-secret-api-key"
	}`
	response, body = doJSONRequest(t, client, http.MethodPost, baseURL+"/api/setup/plan", planPayload)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("plan setup: status=%d body=%s", response.StatusCode, body)
	}
	if bytesContainsString(body, "super-secret-api-key") {
		t.Fatalf("plan response leaked the Headscale API key: %s", body)
	}
	var plan struct {
		Profile string `json:"profile"`
		Actions []struct {
			ID string `json:"id"`
		} `json:"actions"`
		Warnings []struct {
			Code string `json:"code"`
		} `json:"warnings"`
	}
	if err := json.Unmarshal(body, &plan); err != nil {
		t.Fatalf("decode plan: %v", err)
	}
	if plan.Profile != "lab-cgnat" {
		t.Fatalf("plan profile = %q", plan.Profile)
	}
	seenActions := map[string]bool{}
	for _, action := range plan.Actions {
		seenActions[action.ID] = true
	}
	for _, want := range []string{"save_profile", "admin_access_guidance", "headscale_connect", "tailscale_advertise", "firewall_allowances", "firewall_mode"} {
		if !seenActions[want] {
			t.Fatalf("plan missing action %q: %+v", want, plan.Actions)
		}
	}
	seenWarnings := map[string]bool{}
	for _, warning := range plan.Warnings {
		seenWarnings[warning.Code] = true
	}
	if !seenWarnings["firewall_unavailable"] {
		t.Fatalf("plan without firewall support must report firewall_unavailable: %+v", plan.Warnings)
	}

	response, body = doJSONRequest(t, client, http.MethodPost, baseURL+"/api/setup/plan", `{"profile":"invalid"}`)
	if response.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected invalid setup profile 422, got %d: %s", response.StatusCode, body)
	}

	applyPayload := `{"profile":"manual","adminAccess":"lan","meshPlan":"none","firewallMode":"keep"}`
	response, body = doJSONRequest(t, client, http.MethodPost, baseURL+"/api/setup/apply", applyPayload)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("apply setup: status=%d body=%s", response.StatusCode, body)
	}
	var applied struct {
		State struct {
			Profile   string `json:"profile"`
			Completed bool   `json:"completed"`
		} `json:"state"`
		Results []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &applied); err != nil {
		t.Fatalf("decode apply response: %v", err)
	}
	if applied.State.Profile != "manual" {
		t.Fatalf("apply did not save profile: %+v", applied.State)
	}
	if len(applied.Results) == 0 || applied.Results[0].ID != "save_profile" || applied.Results[0].Status != "ok" {
		t.Fatalf("unexpected apply results: %+v", applied.Results)
	}

	// Re-applying the same profile is idempotent and reports unchanged.
	response, body = doJSONRequest(t, client, http.MethodPost, baseURL+"/api/setup/apply", applyPayload)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("re-apply setup: status=%d body=%s", response.StatusCode, body)
	}
	if err := json.Unmarshal(body, &applied); err != nil {
		t.Fatalf("decode re-apply response: %v", err)
	}
	if len(applied.Results) == 0 || applied.Results[0].Status != "unchanged" {
		t.Fatalf("re-apply should report unchanged: %+v", applied.Results)
	}

	blockedPayload := `{"profile":"manual","adminAccess":"lan","meshPlan":"none","firewallMode":"keep","allowedNetworks":["not-a-cidr"]}`
	response, body = doJSONRequest(t, client, http.MethodPost, baseURL+"/api/setup/apply", blockedPayload)
	if response.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected blocked apply 422, got %d: %s", response.StatusCode, body)
	}
	if !bytesContainsString(body, "invalid_firewall_allowances") {
		t.Fatalf("blocked apply should report the safety warning: %s", body)
	}

	response, body = doJSONRequest(t, client, http.MethodPost, baseURL+"/api/setup/complete", `{"skipped":true}`)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("complete setup: status=%d body=%s", response.StatusCode, body)
	}
	var completed struct {
		Completed bool `json:"completed"`
		Skipped   bool `json:"skipped"`
	}
	if err := json.Unmarshal(body, &completed); err != nil {
		t.Fatalf("decode complete state: %v", err)
	}
	if !completed.Completed || !completed.Skipped {
		t.Fatalf("complete did not persist skipped state: %+v", completed)
	}

	response, body = doJSONRequest(t, client, http.MethodPost, baseURL+"/api/setup/reset", `{}`)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("reset setup: status=%d body=%s", response.StatusCode, body)
	}
	if err := json.Unmarshal(body, &completed); err != nil {
		t.Fatalf("decode reset state: %v", err)
	}
	if completed.Completed || completed.Skipped {
		t.Fatalf("reset did not clear completion flags: %+v", completed)
	}
}

func bytesContainsString(body []byte, needle string) bool {
	return len(needle) > 0 && len(body) >= len(needle) && stringContains(string(body), needle)
}

func stringContains(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}
