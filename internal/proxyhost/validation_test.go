package proxyhost

import (
	"testing"

	"github.com/brooqs/quietgateway/internal/model"
)

func TestValidateNormalizesAndAcceptsProxyHost(t *testing.T) {
	host := model.ProxyHost{
		Name:          " Application ",
		DomainNames:   []string{"APP.EXAMPLE.COM", "app.example.com", "www.example.com"},
		ForwardScheme: "HTTP",
		ForwardHost:   "BACKEND.INTERNAL",
		ForwardPort:   8080,
	}
	if err := Validate(&host); err != nil {
		t.Fatalf("validate proxy host: %v", err)
	}
	if host.Name != "Application" || host.ForwardScheme != "http" || host.ForwardHost != "backend.internal" {
		t.Fatalf("host was not normalized: %+v", host)
	}
	if len(host.DomainNames) != 2 {
		t.Fatalf("expected duplicate domains to be removed, got %+v", host.DomainNames)
	}
}

func TestValidateRejectsUnsafeValues(t *testing.T) {
	tests := []struct {
		name string
		host model.ProxyHost
	}{
		{
			name: "invalid domain",
			host: model.ProxyHost{Name: "App", DomainNames: []string{"example.com; return 200"}, ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 80},
		},
		{
			name: "invalid scheme",
			host: model.ProxyHost{Name: "App", DomainNames: []string{"example.com"}, ForwardScheme: "file", ForwardHost: "127.0.0.1", ForwardPort: 80},
		},
		{
			name: "invalid forward host",
			host: model.ProxyHost{Name: "App", DomainNames: []string{"example.com"}, ForwardScheme: "http", ForwardHost: "backend/path", ForwardPort: 80},
		},
		{
			name: "invalid port",
			host: model.ProxyHost{Name: "App", DomainNames: []string{"example.com"}, ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 70000},
		},
		{
			name: "context-changing advanced directive",
			host: model.ProxyHost{Name: "App", DomainNames: []string{"example.com"}, ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 80, AdvancedConfig: "server { listen 8080; }"},
		},
		{
			name: "disallowed advanced directive",
			host: model.ProxyHost{Name: "App", DomainNames: []string{"example.com"}, ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 80, AdvancedConfig: "proxy_pass http://attacker.example;"},
		},
		{
			name: "header injection",
			host: model.ProxyHost{Name: "App", DomainNames: []string{"example.com"}, ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 80, CustomHeaders: []model.ProxyHeader{{Name: "X-Test", Value: "value\r\nInjected: yes"}}},
		},
		{
			name: "reserved custom header",
			host: model.ProxyHost{Name: "App", DomainNames: []string{"example.com"}, ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 80, CustomHeaders: []model.ProxyHeader{{Name: "Host", Value: "attacker.example"}}},
		},
		{
			name: "raw proxy set header",
			host: model.ProxyHost{Name: "App", DomainNames: []string{"example.com"}, ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 80, AdvancedConfig: "proxy_set_header Host attacker.example;"},
		},
		{
			name: "force ssl without certificate",
			host: model.ProxyHost{Name: "App", DomainNames: []string{"example.com"}, ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 80, ForceSSL: true},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := Validate(&test.host); err == nil {
				t.Fatal("expected validation error")
			} else if !IsValidationError(err) {
				t.Fatalf("expected ValidationError, got %T", err)
			}
		})
	}
}
