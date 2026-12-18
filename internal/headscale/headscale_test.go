package headscale

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brooqs/quietgateway/internal/store/sqlite"
)

func newTestService(t *testing.T) (*Service, string) {
	t.Helper()
	dataDir := t.TempDir()
	db, err := sqlite.Open(dataDir)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return NewService(db, dataDir, nil), dataDir
}

type fakeHeadscale struct {
	mu        sync.Mutex
	key       string
	calls     []string
	body      string
	nodeName  string
	approved  []string
	policy    string
	policyVer int
	server    *httptest.Server
}

func newFakeHeadscale(t *testing.T, apiKey string) *fakeHeadscale {
	t.Helper()
	f := &fakeHeadscale{
		key:      apiKey,
		nodeName: "gateway",
		approved: []string{},
		policy: `{
  // keep this comment
  "groups": {"group:personal": ["default@"]},
  "tagOwners": {"tag:vps": ["default@"]},
  "acls": [
    {"action": "accept", "src": ["group:personal"], "dst": ["group:personal:*"]}
  ]
}`,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		writeJSONTest(w, map[string]any{
			"version":   "v0.29.3",
			"commit":    "5aff68b5b9921db5ccb88013bb1740077ab872fb",
			"buildTime": "2026-07-29T12:35:31Z",
			"go":        map[string]string{"version": "go1.26.5", "os": "linux", "arch": "amd64"},
		})
	})
	mux.HandleFunc("/api/v1/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI())
		key := f.key
		f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+key {
			http.Error(w, `{"code":16,"message":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		if len(raw) > 0 {
			f.body = string(raw)
		}
		f.mu.Unlock()
		path := strings.TrimPrefix(r.URL.Path, "/api/v1/")
		switch {
		case path == "user" && r.Method == http.MethodGet:
			writeJSONTest(w, map[string]any{"users": []map[string]any{
				{"id": "1", "name": "default", "createdAt": "2026-05-29T16:47:08Z"},
				{"id": "2", "name": "alice", "createdAt": "2026-06-01T07:54:47Z"},
			}})
		case path == "user" && r.Method == http.MethodPost:
			writeJSONTest(w, map[string]any{"user": map[string]any{"id": "3", "name": "bob", "createdAt": "2026-12-17T19:00:00Z"}})
		case path == "user/2/rename/bobby" && r.Method == http.MethodPost:
			writeJSONTest(w, map[string]any{"user": map[string]any{"id": "2", "name": "bobby"}})
		case path == "user/2" && r.Method == http.MethodDelete:
			writeJSONTest(w, map[string]any{})
		case path == "node" && r.Method == http.MethodGet:
			writeJSONTest(w, map[string]any{"nodes": []map[string]any{f.currentNode()}})
		case path == "node/4" && r.Method == http.MethodGet:
			writeJSONTest(w, map[string]any{"node": f.currentNode()})
		case path == "node/4/rename" && r.Method == http.MethodPost:
			var req map[string]string
			_ = json.Unmarshal(raw, &req)
			f.mu.Lock()
			f.nodeName = req["name"]
			f.mu.Unlock()
			writeJSONTest(w, map[string]any{"node": f.currentNode()})
		case path == "node/4/approve_routes" && r.Method == http.MethodPost:
			var req struct {
				Routes []string `json:"routes"`
			}
			_ = json.Unmarshal(raw, &req)
			f.mu.Lock()
			f.approved = append([]string(nil), req.Routes...)
			f.mu.Unlock()
			writeJSONTest(w, map[string]any{"node": f.currentNode()})
		case path == "node/4" && r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusOK)
			writeJSONTest(w, map[string]any{"node": f.currentNode()})
		case path == "preauthkey" && r.Method == http.MethodPost:
			writeJSONTest(w, map[string]any{"preAuthKey": map[string]any{
				"id": "7", "key": "hskey-auth-NEWKEY", "user": map[string]any{"id": "1", "name": "default"},
				"reusable": true, "ephemeral": false,
				"expiration": "2026-12-18T19:00:00Z", "createdAt": "2026-12-17T19:00:00Z", "aclTags": []string{},
			}})
		case path == "preauthkey/expire" && r.Method == http.MethodPost:
			writeJSONTest(w, map[string]any{})
		case path == "policy" && r.Method == http.MethodGet:
			f.mu.Lock()
			policy := f.policy
			version := f.policyVer
			f.mu.Unlock()
			w.Header().Set("ETag", `"`+strconv.Itoa(version)+`"`)
			writeJSONTest(w, map[string]any{"policy": policy, "updatedAt": "2026-12-17T19:00:00Z"})
		case path == "policy" && r.Method == http.MethodPut:
			var req struct {
				Policy string `json:"policy"`
			}
			_ = json.Unmarshal(raw, &req)
			f.mu.Lock()
			f.policy = req.Policy
			f.policyVer++
			f.mu.Unlock()
			writeJSONTest(w, map[string]any{"policy": req.Policy})
		default:
			http.Error(w, `{"code":5,"message":"Not Found"}`, http.StatusNotFound)
		}
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func writeJSONTest(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func (f *fakeHeadscale) currentNode() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	node := testNodeWire()
	node["name"] = f.nodeName
	node["givenName"] = f.nodeName
	node["approvedRoutes"] = append([]string(nil), f.approved...)
	return node
}

func testNodeWire() map[string]any {
	return map[string]any{
		"id": "4", "machineKey": "mkey:3e2ca635385c70a0e2e374adfa41d63c9f74f817c9b0ac2f0fabfb964b65f573",
		"nodeKey":     "nodekey:b7610974f1083c62d760aca00509c48ae6cf6a6d57fc32244406c324e3389675",
		"discoKey":    "discokey:d1b69a2d08190544f2135667f4f817b768e032bed015d3ebaea9a4a24da6f734",
		"ipAddresses": []string{"100.64.0.4"}, "name": "gateway", "hostname": "",
		"givenName": "gateway", "user": map[string]any{"id": "1", "name": "default"},
		"lastSeen": "2026-12-17T19:29:03Z", "expiry": "", "createdAt": "2026-05-29T20:38:42Z",
		"registerMethod": "REGISTER_METHOD_AUTH_KEY", "online": true,
		"approvedRoutes": []string{}, "availableRoutes": []string{"172.16.128.0/24"},
		"subnetRoutes": []string{}, "tags": []string{},
	}
}

func TestUpdateConfigTestsConnectionAndStoresKeySecret(t *testing.T) {
	service, dataDir := newTestService(t)
	fake := newFakeHeadscale(t, "hskey-api-good-key")
	ctx := context.Background()

	// Wrong API key must fail the connection test and persist nothing.
	if _, err := service.UpdateConfig(ctx, fake.server.URL, "https://mesh.example.com", "hskey-api-wrong", false); err == nil {
		t.Fatal("expected connection test failure for wrong key")
	}
	config, err := service.Config(ctx)
	if err != nil {
		t.Fatalf("config after failure: %v", err)
	}
	if config.APIURL != "" || config.APIKeyConfigured {
		t.Fatalf("failed update must not persist config: %+v", config)
	}

	// Valid config: tested, persisted, secret file 0600, key never public.
	status, err := service.UpdateConfig(ctx, fake.server.URL+"/", "https://mesh.example.com/", "hskey-api-good-key", false)
	if err != nil {
		t.Fatalf("update config: %v", err)
	}
	if !status.Connected || status.Version == nil || status.Version.Version != "v0.29.3" {
		t.Fatalf("unexpected status: %+v", status)
	}
	if status.Config.APIURL != fake.server.URL || status.Config.LoginServer != "https://mesh.example.com" {
		t.Fatalf("url normalization failed: %+v", status.Config)
	}
	info, err := os.Stat(filepath.Join(dataDir, "secrets", "headscale-api-key"))
	if err != nil {
		t.Fatalf("headscale secret missing: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("secret mode = %o, want 600", info.Mode().Perm())
	}
	encoded, _ := json.Marshal(status)
	if strings.Contains(string(encoded), "hskey-api-good-key") {
		t.Fatal("API key leaked in status JSON")
	}
}

func TestNodesAreSanitizedAndRoutesApproved(t *testing.T) {
	service, _ := newTestService(t)
	fake := newFakeHeadscale(t, "hskey-api-good-key")
	ctx := context.Background()
	if _, err := service.UpdateConfig(ctx, fake.server.URL, "https://mesh.example.com", "hskey-api-good-key", false); err != nil {
		t.Fatalf("update config: %v", err)
	}

	nodes, err := service.Nodes(ctx)
	if err != nil {
		t.Fatalf("list nodes: %v", err)
	}
	if len(nodes) != 1 || nodes[0].ID != "4" {
		t.Fatalf("unexpected nodes: %+v", nodes)
	}
	encoded, _ := json.Marshal(nodes)
	if strings.Contains(string(encoded), "3e2ca635385c70a0") || strings.Contains(string(encoded), "b7610974f1083c62") {
		t.Fatalf("full key material leaked to node view: %s", encoded)
	}
	if nodes[0].MachineKeyPrefix == "" || !strings.Contains(nodes[0].MachineKeyPrefix, "…") {
		t.Fatalf("expected redacted key prefix: %+v", nodes[0])
	}

	updated, err := service.RenameNode(ctx, "4", "gateway-renamed")
	if err != nil {
		t.Fatalf("rename node: %v", err)
	}
	if updated.GivenName != "gateway-renamed" {
		t.Fatalf("rename not reflected: %+v", updated)
	}

	routed, err := service.ApproveRoutes(ctx, "4", []string{" 172.16.128.0/24 ", "172.16.128.0/24"})
	if err != nil {
		t.Fatalf("approve routes: %v", err)
	}
	if len(routed.ApprovedRoutes) != 1 || routed.ApprovedRoutes[0] != "172.16.128.0/24" {
		t.Fatalf("approved routes mismatch: %+v", routed.ApprovedRoutes)
	}
	if _, err := service.ApproveRoutes(ctx, "4", []string{"not-a-cidr"}); err == nil {
		t.Fatal("non-CIDR route must be rejected")
	}
	if err := service.DeleteNode(ctx, "4"); err != nil {
		t.Fatalf("delete node: %v", err)
	}
}

func TestRegisterNodeMintsKeyAndCommand(t *testing.T) {
	service, _ := newTestService(t)
	fake := newFakeHeadscale(t, "hskey-api-good-key")
	ctx := context.Background()
	if _, err := service.UpdateConfig(ctx, fake.server.URL, "https://mesh.example.com", "hskey-api-good-key", false); err != nil {
		t.Fatalf("update config: %v", err)
	}
	result, err := service.RegisterNode(ctx, "default", true, false, 24*time.Hour, []string{"172.16.128.0/24"})
	if err != nil {
		t.Fatalf("register node: %v", err)
	}
	if result.Key != "hskey-auth-NEWKEY" {
		t.Fatalf("unexpected key: %+v", result)
	}
	wantCommand := "tailscale up --login-server https://mesh.example.com --authkey hskey-auth-NEWKEY --advertise-routes=172.16.128.0/24"
	if result.Command != wantCommand {
		t.Fatalf("command = %q, want %q", result.Command, wantCommand)
	}
	if len(result.Routes) != 1 || result.Routes[0] != "172.16.128.0/24" {
		t.Fatalf("unexpected routes: %+v", result.Routes)
	}
	var sent map[string]any
	if err := json.Unmarshal([]byte(fake.body), &sent); err != nil {
		t.Fatalf("decode create body: %v", err)
	}
	if sent["user"] != float64(1) || sent["reusable"] != true {
		t.Fatalf("unexpected preauthkey create body: %v", sent)
	}
	expiration, ok := sent["expiration"].(string)
	if !ok {
		t.Fatalf("expiration must be RFC3339: %v", sent)
	}
	parsedExpiration, err := time.Parse(time.RFC3339, expiration)
	if err != nil {
		t.Fatalf("expiration is not RFC3339: %v (%v)", expiration, err)
	}
	if time.Until(parsedExpiration) < 23*time.Hour || time.Until(parsedExpiration) > 25*time.Hour {
		t.Fatalf("expiration not ~24h ahead: %v", parsedExpiration)
	}
	if err := service.ExpirePreAuthKey(ctx, "7"); err != nil {
		t.Fatalf("expire preauth key: %v", err)
	}
}

func TestUserOperationsResolveIDs(t *testing.T) {
	service, _ := newTestService(t)
	fake := newFakeHeadscale(t, "hskey-api-good-key")
	ctx := context.Background()
	if _, err := service.UpdateConfig(ctx, fake.server.URL, "https://mesh.example.com", "hskey-api-good-key", false); err != nil {
		t.Fatalf("update config: %v", err)
	}
	created, err := service.CreateUser(ctx, "bob")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if created.ID != "3" || created.Name != "bob" {
		t.Fatalf("create user envelope not decoded: %+v", created)
	}
	if err := service.RenameUser(ctx, "alice", "bobby"); err != nil {
		t.Fatalf("rename user: %v", err)
	}
	if err := service.DeleteUser(ctx, "alice"); err != nil {
		t.Fatalf("delete user: %v", err)
	}
	if err := service.DeleteUser(ctx, "missing-user"); err == nil {
		t.Fatal("deleting an unknown user must fail")
	}
}

func TestPolicyEditingPreservesCommentsAndEnsuresSubnetRule(t *testing.T) {
	service, _ := newTestService(t)
	fake := newFakeHeadscale(t, "hskey-api-good-key")
	ctx := context.Background()
	if _, err := service.UpdateConfig(ctx, fake.server.URL, "https://mesh.example.com", "hskey-api-good-key", false); err != nil {
		t.Fatalf("update config: %v", err)
	}

	view, err := service.Policy(ctx)
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}
	if len(view.Groups) != 1 || view.Groups[0].Name != "group:personal" {
		t.Fatalf("unexpected groups: %+v", view.Groups)
	}
	if len(view.Rules) != 1 || len(view.Tags) != 1 {
		t.Fatalf("unexpected policy view: %+v", view)
	}

	if _, err := service.MutatePolicyGroup(ctx, PolicyEntryRequest{
		Op: "create", Name: "family", Members: []string{"alice", "bob@", "alice"},
	}); err != nil {
		t.Fatalf("create group: %v", err)
	}
	if _, err := service.MutatePolicyTag(ctx, PolicyEntryRequest{
		Op: "create", Name: "tag:prod", Members: []string{"alice"},
	}); err != nil {
		t.Fatalf("create tag: %v", err)
	}
	if _, err := service.MutatePolicyRule(ctx, PolicyRuleRequest{
		Op: "create", Action: "accept", Src: []string{"group:family"}, Dst: []string{"100.64.0.6:53"},
	}); err != nil {
		t.Fatalf("create rule: %v", err)
	}
	view, err = service.Policy(ctx)
	if err != nil {
		t.Fatalf("get policy after edits: %v", err)
	}
	if len(view.Groups) != 2 || len(view.Rules) != 2 {
		t.Fatalf("policy edits missing: %+v", view)
	}
	// Comments must survive the read-modify-write.
	fake.mu.Lock()
	rawPolicy := fake.policy
	fake.mu.Unlock()
	if !strings.Contains(rawPolicy, "// keep this comment") {
		t.Fatalf("policy comment was lost:\n%s", rawPolicy)
	}

	// EnsureSubnetRule adds the route rule once and is idempotent.
	view, added, err := service.EnsureSubnetRule(ctx, []string{"group:personal"}, "172.16.128.0/24")
	if err != nil {
		t.Fatalf("ensure subnet rule: %v", err)
	}
	if !added {
		t.Fatal("subnet rule should have been added")
	}
	found := false
	for _, rule := range view.Rules {
		for _, dst := range rule.Dst {
			if dst == "172.16.128.0/24:*" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("subnet rule not present: %+v", view.Rules)
	}
	_, added, err = service.EnsureSubnetRule(ctx, []string{"group:personal"}, "172.16.128.0/24")
	if err != nil {
		t.Fatalf("ensure subnet rule second time: %v", err)
	}
	if added {
		t.Fatal("subnet rule must not be duplicated")
	}
}

func TestOverviewAggregatesCountsAndLastSeen(t *testing.T) {
	service, _ := newTestService(t)
	fake := newFakeHeadscale(t, "hskey-api-good-key")
	ctx := context.Background()
	if _, err := service.UpdateConfig(ctx, fake.server.URL, "https://mesh.example.com", "hskey-api-good-key", false); err != nil {
		t.Fatalf("update config: %v", err)
	}
	overview, err := service.Overview(ctx)
	if err != nil {
		t.Fatalf("overview: %v", err)
	}
	if overview.UserCount != 2 || overview.NodeCount != 1 || overview.OnlineNodes != 1 || overview.LastSeenNode != "gateway" {
		t.Fatalf("unexpected overview: %+v", overview)
	}
}
