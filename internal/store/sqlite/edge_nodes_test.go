package sqlite

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/store"
)

func TestEdgeNodeRoundtrip(t *testing.T) {
	db := openWireGuardTestStore(t)
	ctx := context.Background()
	created, err := db.CreateEdgeNode(ctx, model.EdgeNode{Name: "metroplex", URL: "http://100.64.0.6:8444"})
	if err != nil {
		t.Fatalf("create edge node: %v", err)
	}
	if created.ID == 0 || created.Name != "metroplex" {
		t.Fatalf("unexpected created node: %+v", created)
	}
	now := time.Now().UTC().Truncate(time.Second)
	created.Version = "v1"
	created.LastError = ""
	created.LastSeenAt = &now
	if err := db.UpdateEdgeNode(ctx, created); err != nil {
		t.Fatalf("update edge node: %v", err)
	}
	loaded, err := db.EdgeNodeByID(ctx, created.ID)
	if err != nil {
		t.Fatalf("get edge node: %v", err)
	}
	if loaded.Version != "v1" || loaded.LastSeenAt == nil || !loaded.LastSeenAt.Equal(now) {
		t.Fatalf("status not persisted: %+v", loaded)
	}
	nodes, err := db.ListEdgeNodes(ctx)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("list edge nodes: %v %+v", err, nodes)
	}
	if err := db.DeleteEdgeNode(ctx, created.ID); err != nil {
		t.Fatalf("delete edge node: %v", err)
	}
	if _, err := db.EdgeNodeByID(ctx, created.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted node must be not found: %v", err)
	}
}

func TestProxyHostNodeIDRoundtrip(t *testing.T) {
	db := openWireGuardTestStore(t)
	ctx := context.Background()
	created, err := db.CreateProxyHost(ctx, model.ProxyHost{
		NodeID: 7, Name: "edge-host", DomainNames: []string{"edge.example.com"},
		ForwardScheme: "http", ForwardHost: "172.16.128.250", ForwardPort: 8096, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create proxy host: %v", err)
	}
	if created.NodeID != 7 {
		t.Fatalf("node id not persisted: %+v", created)
	}
	created.NodeID = 0
	if _, err := db.UpdateProxyHost(ctx, created); err != nil {
		t.Fatalf("update proxy host: %v", err)
	}
	loaded, err := db.ProxyHostByID(ctx, created.ID)
	if err != nil || loaded.NodeID != 0 {
		t.Fatalf("node id not updated: %v %+v", err, loaded)
	}
	hosts, err := db.ListProxyHosts(ctx)
	if err != nil || len(hosts) != 1 || hosts[0].NodeID != 0 {
		t.Fatalf("list hosts node id: %v %+v", err, hosts)
	}
}
