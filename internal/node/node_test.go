package node

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/nginx"
)

type fakeNginx struct {
	applied []model.ProxyHost
	err     error
}

func (f *fakeNginx) Apply(ctx context.Context, hosts []model.ProxyHost) error {
	if f.err != nil {
		return f.err
	}
	f.applied = append([]model.ProxyHost(nil), hosts...)
	return nil
}

func (f *fakeNginx) Status() nginx.Status {
	return nginx.Status{Managed: true, BinaryAvailable: true}
}

func selfSignedPEM(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example.com"},
		DNSNames:     []string{"test.example.com"},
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
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(chain), string(keyPEM)
}

func request(t *testing.T, handler http.Handler, method, path, token string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestAgentRequiresValidToken(t *testing.T) {
	agent := NewAgent("test", t.TempDir(), "secret-token", &fakeNginx{}, nil)
	handler := agent.Handler()

	if rec := request(t, handler, http.MethodGet, "/api/node/status", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", rec.Code)
	}
	if rec := request(t, handler, http.MethodGet, "/api/node/status", "wrong", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", rec.Code)
	}
	rec := request(t, handler, http.MethodGet, "/api/node/status", "secret-token", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid token status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}

func TestAgentApplyMaterializesAssetsAndCallsNginx(t *testing.T) {
	dataDir := t.TempDir()
	applier := &fakeNginx{}
	agent := NewAgent("1.2.3", dataDir, "token", applier, nil)
	chain, key := selfSignedPEM(t)
	certID := int64(7)
	listID := int64(3)
	state := DesiredState{
		Certificates: []Certificate{{ID: certID, FullChainPEM: chain, PrivateKeyPEM: key}},
		AccessLists: []AccessList{{
			ID: listID, Name: "office", SatisfyAny: true, PassAuth: true,
			Clients:  []model.AccessListClient{{Address: "10.0.0.0/8", Directive: "allow"}},
			Users:    []model.AccessListUser{{Username: "alice"}},
			Htpasswd: "alice:$2y$hash\n",
		}},
		Hosts: []model.ProxyHost{{
			ID: 1, Name: "test", DomainNames: []string{"test.example.com"},
			ForwardScheme: "http", ForwardHost: "172.16.128.250", ForwardPort: 8096,
			Enabled: true, CertificateID: &certID, ForceSSL: true, AccessListID: &listID,
		}},
	}
	body, _ := json.Marshal(state)
	rec := request(t, agent.Handler(), http.MethodPut, "/api/node/apply", "token", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("apply status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if len(applier.applied) != 1 {
		t.Fatalf("expected 1 applied host, got %d", len(applier.applied))
	}
	host := applier.applied[0]
	wantChain := filepath.Join(dataDir, "certificates", "7", "fullchain.pem")
	wantKey := filepath.Join(dataDir, "certificates", "7", "privkey.pem")
	if host.SSLCertificatePath != wantChain || host.SSLPrivateKeyPath != wantKey {
		t.Fatalf("certificate paths not rewritten: %+v", host)
	}
	if host.AccessList == nil || host.AccessList.AuthFilePath != filepath.Join(dataDir, "access-lists", "3", "htpasswd") {
		t.Fatalf("access list not attached: %+v", host.AccessList)
	}
	for _, path := range []string{wantChain, wantKey, host.AccessList.AuthFilePath} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("materialized file missing %s: %v", path, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %o, want 600", path, info.Mode().Perm())
		}
	}
	htpasswd, _ := os.ReadFile(host.AccessList.AuthFilePath)
	if strings.TrimSpace(string(htpasswd)) != "alice:$2y$hash" {
		t.Fatalf("unexpected htpasswd content: %q", htpasswd)
	}
	statusRec := request(t, agent.Handler(), http.MethodGet, "/api/node/status", "token", nil)
	if statusRec.Code != http.StatusOK || !strings.Contains(statusRec.Body.String(), `"hosts":1`) {
		t.Fatalf("unexpected status response: %d %s", statusRec.Code, statusRec.Body.String())
	}
}

func TestAgentApplyRejectsInvalidCertificateAndUnknownReferences(t *testing.T) {
	applier := &fakeNginx{}
	agent := NewAgent("test", t.TempDir(), "token", applier, nil)
	state := DesiredState{
		Certificates: []Certificate{{ID: 1, FullChainPEM: "not-a-cert", PrivateKeyPEM: "not-a-key"}},
	}
	body, _ := json.Marshal(state)
	rec := request(t, agent.Handler(), http.MethodPut, "/api/node/apply", "token", body)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid certificate status = %d, want 422", rec.Code)
	}
	if len(applier.applied) != 0 {
		t.Fatal("invalid payload must not reach nginx")
	}

	certID := int64(99)
	hostState := DesiredState{Hosts: []model.ProxyHost{{ID: 1, Name: "x", CertificateID: &certID}}}
	body, _ = json.Marshal(hostState)
	rec = request(t, agent.Handler(), http.MethodPut, "/api/node/apply", "token", body)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown certificate status = %d, want 422", rec.Code)
	}
}

func TestAgentApplyRejectsMalformedJSONAndOversizedBody(t *testing.T) {
	agent := NewAgent("test", t.TempDir(), "token", &fakeNginx{}, nil)
	rec := request(t, agent.Handler(), http.MethodPut, "/api/node/apply", "token", []byte(`{"hosts":`))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed JSON status = %d, want 400", rec.Code)
	}
	huge := bytes.Repeat([]byte("a"), maxApplyBody+1)
	rec = request(t, agent.Handler(), http.MethodPut, "/api/node/apply", "token", huge)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized body status = %d, want 400", rec.Code)
	}
}
