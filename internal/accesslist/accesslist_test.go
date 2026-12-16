package accesslist

import (
	"os"
	"strings"
	"testing"

	"github.com/brooqs/quietgateway/internal/model"
)

func TestValidateNormalizesClientsAndUsers(t *testing.T) {
	hash, err := HashPassword("strong-basic-auth-password")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	list := model.AccessList{
		Name:       " Office ",
		SatisfyAny: true,
		PassAuth:   false,
		Clients: []model.AccessListClient{
			{Address: "10.0.0.0/8", Directive: "ALLOW"},
			{Address: "10.0.0.5", Directive: "deny"},
			{Address: "2001:db8::1/64", Directive: "allow"},
			{Address: "all", Directive: "deny"},
		},
		Users: []model.AccessListUser{{Username: " ops ", PasswordHash: hash}},
	}
	if err := Validate(&list); err != nil {
		t.Fatalf("validate access list: %v", err)
	}
	if list.Name != "Office" || list.Clients[0].Directive != "allow" || list.Clients[2].Address != "2001:db8::/64" || list.Clients[3].Address != "all" {
		t.Fatalf("unexpected normalized access list: %+v", list)
	}
	if list.Users[0].Username != "ops" || list.Users[0].PasswordHash != hash {
		t.Fatalf("unexpected normalized user: %+v", list.Users)
	}
}

func TestValidateRejectsUnsafeValues(t *testing.T) {
	hash, err := HashPassword("strong-basic-auth-password")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	tests := []struct {
		name string
		list model.AccessList
	}{
		{name: "empty name", list: model.AccessList{Name: " "}},
		{name: "bad directive", list: model.AccessList{Name: "x", Clients: []model.AccessListClient{{Address: "10.0.0.1", Directive: "reject"}}}},
		{name: "bad address", list: model.AccessList{Name: "x", Clients: []model.AccessListClient{{Address: "10.0.0.0/99", Directive: "allow"}}}},
		{name: "duplicate client", list: model.AccessList{Name: "x", Clients: []model.AccessListClient{{Address: "10.0.0.1", Directive: "allow"}, {Address: "10.0.0.1", Directive: "allow"}}}},
		{name: "bad username", list: model.AccessList{Name: "x", Users: []model.AccessListUser{{Username: "bad name", PasswordHash: hash}}}},
		{name: "bad hash", list: model.AccessList{Name: "x", Users: []model.AccessListUser{{Username: "ops", PasswordHash: "plain"}}}},
		{name: "duplicate user", list: model.AccessList{Name: "x", Users: []model.AccessListUser{{Username: "ops", PasswordHash: hash}, {Username: "ops", PasswordHash: hash}}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := Validate(&test.list); err == nil || !IsValidationError(err) {
				t.Fatalf("expected validation error, got %v", err)
			}
		})
	}
}

func TestHashPasswordAndAuthFileLifecycle(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("expected short password to be rejected")
	}
	hash, err := HashPassword("strong-basic-auth-password")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if !strings.HasPrefix(hash, "{SHA}") || len(hash) <= len("{SHA}") {
		t.Fatalf("unexpected password hash: %q", hash)
	}
	dataDir := t.TempDir()
	path, err := WriteAuthFile(dataDir, 5, []model.AccessListUser{{Username: "ops", PasswordHash: hash}})
	if err != nil {
		t.Fatalf("write auth file: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read auth file: %v", err)
	}
	if string(content) != "ops:"+hash+"\n" {
		t.Fatalf("unexpected auth file content: %q", content)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("unexpected auth file permissions: %+v err=%v", info, err)
	}
	if _, err := WriteAuthFile(dataDir, 5, nil); err != nil {
		t.Fatalf("remove auth file users: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expected auth file to be removed, got %v", err)
	}
	if _, err := WriteAuthFile(dataDir, 6, []model.AccessListUser{{Username: "ops", PasswordHash: hash}}); err != nil {
		t.Fatalf("write another auth file: %v", err)
	}
	if err := RemoveAuthFiles(dataDir, 6); err != nil {
		t.Fatalf("remove auth files: %v", err)
	}
}
