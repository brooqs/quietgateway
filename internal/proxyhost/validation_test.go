package proxyhost

import (
	"testing"

	"github.com/brooqs/npm-go/internal/model"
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
