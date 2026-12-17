package nodehub

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/brooqs/quietgateway/internal/accesslist"
	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/node"
	"github.com/brooqs/quietgateway/internal/store/sqlite"
)

func newTestService(t *testing.T) (*Service, *sqlite.DB, string) {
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
	return NewService(db, dataDir, nil), db, dataDir
}

func testCertificatePEM(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "j.dhy.tr"},
		DNSNames:     []string{"j.dhy.tr"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func TestCreateSyncAndDeleteEdgeNode(t *testing.T) {
	service, db, dataDir := newTestService(t)
	ctx := context.Background()

	// Prepare an issued certificate and an access list used by the edge host.
	chain, key := testCertificatePEM(t)
	certDir := filepath.Join(dataDir, "certs", "1")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		t.Fatalf("mkdir cert: %v", err)
	}
	chainPath := filepath.Join(certDir, "fullchain.pem")
	keyPath := filepath.Join(certDir, "privkey.pem")
	if err := os.WriteFile(chainPath, []byte(chain), 0o600); err != nil {
		t.Fatalf("write chain: %v", err)
	}
	if err := os.WriteFile(keyPath, []byte(key), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	createdCert, err := db.CreateCertificate(ctx, model.Certificate{
		Name: "j", Domains: []string{"j.dhy.tr"}, Email: "admin@example.com",
		Provider: "cloudflare", Status: "issued", CertificatePath: chainPath, PrivateKeyPath: keyPath,
	})
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	hash, _ := accesslist.HashPassword("secret-password")
	createdList, err := db.CreateAccessList(ctx, model.AccessList{
		Name: "office", SatisfyAny: true, PassAuth: true,
		Clients: []model.AccessListClient{{Address: "10.0.0.0/8", Directive: "allow"}},
		Users:   []model.AccessListUser{{Username: "alice", PasswordHash: hash}},
	})
	if err != nil {
		t.Fatalf("create access list: %v", err)
	}
	authPath, err := accesslist.AuthFilePath(dataDir, createdList.ID)
	if err != nil {
		t.Fatalf("auth path: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(authPath), 0o700); err != nil {
		t.Fatalf("mkdir auth: %v", err)
	}
	if err := os.WriteFile(authPath, []byte("alice:"+hash+"\n"), 0o600); err != nil {
		t.Fatalf("write htpasswd: %v", err)
	}

	var mu sync.Mutex
	var authHeader string
	var received node.DesiredState
	nodeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeader = r.Header.Get("Authorization")
		mu.Unlock()
		if r.Method != http.MethodPut || r.URL.Path != "/api/node/apply" {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var state node.DesiredState
		if err := json.Unmarshal(body, &state); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = state
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"applied": true, "version": "test-1", "hosts": len(state.Hosts)})
	}))
	defer nodeServer.Close()

	edgeNode, token, err := service.Create(ctx, "metroplex", nodeServer.URL)
	if err != nil {
		t.Fatalf("create edge node: %v", err)
	}
	if len(token) < 32 {
		t.Fatalf("token too short: %d", len(token))
	}
	tokenInfo, err := os.Stat(filepath.Join(dataDir, "secrets", "edge-node-1.token"))
	if err != nil || tokenInfo.Mode().Perm() != 0o600 {
		t.Fatalf("token file missing or wrong mode: %v %v", tokenInfo, err)
	}

	if _, err := db.CreateProxyHost(ctx, model.ProxyHost{
		NodeID: edgeNode.ID, Name: "jellyfin", DomainNames: []string{"j.dhy.tr"},
		ForwardScheme: "http", ForwardHost: "172.16.128.250", ForwardPort: 8096,
		Enabled: true, CertificateID: &createdCert.ID, ForceSSL: true, AccessListID: &createdList.ID,
	}); err != nil {
		t.Fatalf("create proxy host: %v", err)
	}

	synced, err := service.Sync(ctx, edgeNode.ID)
	if err != nil {
		t.Fatalf("sync edge node: %v", err)
	}
	if synced.Version != "test-1" || synced.LastSeenAt == nil {
		t.Fatalf("sync status not recorded: %+v", synced)
	}
	mu.Lock()
	if authHeader != "Bearer "+token {
		t.Errorf("node auth header = %q, want Bearer token", authHeader)
	}
	state := received
	mu.Unlock()
	if len(state.Hosts) != 1 || state.Hosts[0].NodeID != edgeNode.ID || state.Hosts[0].Name != "jellyfin" {
		t.Fatalf("unexpected desired hosts: %+v", state.Hosts)
	}
	if len(state.Certificates) != 1 || state.Certificates[0].ID != createdCert.ID || state.Certificates[0].FullChainPEM != chain {
		t.Fatalf("unexpected desired certificates: %+v", state.Certificates)
	}
	if len(state.AccessLists) != 1 || state.AccessLists[0].ID != createdList.ID || state.AccessLists[0].Htpasswd == "" {
		t.Fatalf("unexpected desired access lists: %+v", state.AccessLists)
	}

	if err := service.Delete(ctx, edgeNode.ID); err != nil {
		t.Fatalf("delete edge node: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "secrets", "edge-node-1.token")); !os.IsNotExist(err) {
		t.Fatalf("token file must be removed: %v", err)
	}
}

func TestCreateEdgeNodeValidatesInput(t *testing.T) {
	service, _, _ := newTestService(t)
	ctx := context.Background()
	if _, _, err := service.Create(ctx, "", "http://100.64.0.6:8444"); err == nil {
		t.Fatal("empty name must be rejected")
	}
	for _, bad := range []string{"", "100.64.0.6:8444", "ftp://host", "http://host/?x=1", "http://user:pass@host"} {
		if _, _, err := service.Create(ctx, "node", bad); err == nil {
			t.Fatalf("URL %q must be rejected", bad)
		}
	}
}

func TestSyncFailsAndRecordsErrorWhenNodeUnreachable(t *testing.T) {
	service, _, _ := newTestService(t)
	ctx := context.Background()
	edgeNode, _, err := service.Create(ctx, "offline", "http://127.0.0.1:1")
	if err != nil {
		t.Fatalf("create edge node: %v", err)
	}
	if _, err := service.Sync(ctx, edgeNode.ID); err == nil {
		t.Fatal("sync to unreachable node must fail")
	}
	nodes, err := service.List(ctx)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("list edge nodes: %v %+v", err, nodes)
	}
	if nodes[0].LastError == "" {
		t.Fatal("failed sync must record lastError")
	}
}
