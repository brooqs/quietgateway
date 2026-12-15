package nginx

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/brooqs/npm-go/internal/model"
)

func TestRenderIncludesOnlyEnabledHosts(t *testing.T) {
	hosts := []model.ProxyHost{
		{
			Name:          "Active",
			DomainNames:   []string{"active.example.com", "www.active.example.com"},
			ForwardScheme: "http",
			ForwardHost:   "127.0.0.1",
			ForwardPort:   8080,
			Enabled:       true,
		},
		{
			Name:          "Disabled",
			DomainNames:   []string{"disabled.example.com"},
			ForwardScheme: "http",
			ForwardHost:   "127.0.0.1",
			ForwardPort:   8081,
			Enabled:       false,
		},
	}

	content, err := Render(hosts)
	if err != nil {
		t.Fatalf("render configuration: %v", err)
	}
	output := string(content)
	if !strings.Contains(output, "active.example.com www.active.example.com") {
		t.Fatalf("active domains missing from output:\n%s", output)
	}
	if !strings.Contains(output, "proxy_pass http://127.0.0.1:8080;") {
		t.Fatalf("proxy target missing from output:\n%s", output)
	}
	if strings.Contains(output, "disabled.example.com") {
		t.Fatalf("disabled host must not be rendered:\n%s", output)
	}
}

func TestRenderSupportsIPv6Targets(t *testing.T) {
	content, err := Render([]model.ProxyHost{{
		Name:          "IPv6",
		DomainNames:   []string{"ipv6.example.com"},
		ForwardScheme: "http",
		ForwardHost:   "2001:db8::1",
		ForwardPort:   8080,
		Enabled:       true,
	}})
	if err != nil {
		t.Fatalf("render configuration: %v", err)
	}
	if !strings.Contains(string(content), "proxy_pass http://[2001:db8::1]:8080;") {
		t.Fatalf("IPv6 proxy target is invalid:\n%s", content)
	}
}

func TestApplyRestoresPreviousConfigurationAfterTestFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX shell script")
	}

	directory := t.TempDir()
	includeDirectory := filepath.Join(directory, "conf.d")
	if err := os.MkdirAll(includeDirectory, 0o750); err != nil {
		t.Fatalf("create include directory: %v", err)
	}

	fakeNginx := filepath.Join(directory, "nginx")
	script := "#!/bin/sh\nif [ \"$1\" = \"-t\" ]; then echo 'invalid configuration' >&2; exit 1; fi\nexit 0\n"
	if err := os.WriteFile(fakeNginx, []byte(script), 0o750); err != nil {
		t.Fatalf("write fake nginx: %v", err)
	}

	generatedPath := filepath.Join(includeDirectory, generatedFileName)
	previous := []byte("# previous valid configuration\n")
	if err := os.WriteFile(generatedPath, previous, 0o640); err != nil {
		t.Fatalf("write previous configuration: %v", err)
	}

	manager := New(fakeNginx, filepath.Join(directory, "nginx.conf"), includeDirectory, true)
	err := manager.Apply(context.Background(), []model.ProxyHost{{
		Name:          "Invalid host",
		DomainNames:   []string{"invalid.example.com"},
		ForwardScheme: "http",
		ForwardHost:   "127.0.0.1",
		ForwardPort:   8080,
		Enabled:       true,
	}})
	if err == nil {
		t.Fatal("expected nginx test error")
	}

	current, readErr := os.ReadFile(generatedPath)
	if readErr != nil {
		t.Fatalf("read restored configuration: %v", readErr)
	}
	if string(current) != string(previous) {
		t.Fatalf("previous configuration was not restored:\n%s", current)
	}
}
