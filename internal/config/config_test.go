package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestLoadUsesLoopbackByDefault(t *testing.T) {
	t.Setenv("QUIETGATEWAY_LISTEN", "")
	t.Setenv("QUIETGATEWAY_MANAGE_NGINX", "")
	t.Setenv("QUIETGATEWAY_SECURE_COOKIE", "")
	t.Setenv("QUIETGATEWAY_SESSION_TTL", "")
	t.Setenv("QUIETGATEWAY_NGINX_CA_BUNDLE", "")
	if runtime.GOOS == "windows" {
		caBundle := filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(caBundle, []byte("test"), 0o600); err != nil {
			t.Fatalf("write test CA bundle: %v", err)
		}
		t.Setenv("QUIETGATEWAY_NGINX_CA_BUNDLE", caBundle)
	}

	cfg, err := Load(nil)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:8090" {
		t.Fatalf("expected loopback default, got %q", cfg.ListenAddr)
	}
}

func TestPlatformNginxDefaults(t *testing.T) {
	if got := defaultNginxConfigFor("windows"); got != `C:\nginx\conf\nginx.conf` {
		t.Fatalf("unexpected Windows nginx config default: %q", got)
	}
	if got := defaultNginxIncludeDirFor("windows"); got != `C:\nginx\conf\conf.d` {
		t.Fatalf("unexpected Windows nginx include default: %q", got)
	}
	if got := defaultCABundleFor("windows"); got != "" {
		t.Fatalf("expected no implicit Windows CA bundle, got %q", got)
	}
	if got := defaultNginxConfigFor("linux"); got != "/etc/nginx/nginx.conf" {
		t.Fatalf("unexpected Linux nginx config default: %q", got)
	}
	if got := defaultCABundleFor("darwin"); got != "/etc/ssl/cert.pem" {
		t.Fatalf("unexpected macOS CA bundle default: %q", got)
	}
}

func TestLoadRejectsEmptyCABundleWhenVerificationEnabled(t *testing.T) {
	t.Setenv("QUIETGATEWAY_MANAGE_NGINX", "true")
	t.Setenv("QUIETGATEWAY_NGINX_VERIFY_UPSTREAM_TLS", "true")
	_, err := Load([]string{"--nginx-ca-bundle="})
	if err == nil {
		t.Fatal("expected empty CA bundle with verification enabled to be rejected")
	}
}

func TestLoadAllowsEmptyCABundleWhenVerificationDisabled(t *testing.T) {
	t.Setenv("QUIETGATEWAY_MANAGE_NGINX", "true")
	t.Setenv("QUIETGATEWAY_NGINX_VERIFY_UPSTREAM_TLS", "false")
	cfg, err := Load([]string{"--nginx-ca-bundle="})
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.VerifyUpstreamTLS || cfg.NginxCABundle != "" {
		t.Fatalf("unexpected nginx TLS configuration: %+v", cfg)
	}
}

func TestLoadRejectsMalformedEnvironmentValues(t *testing.T) {
	t.Run("boolean", func(t *testing.T) {
		t.Setenv("QUIETGATEWAY_MANAGE_NGINX", "flase")
		if _, err := Load(nil); err == nil {
			t.Fatal("expected malformed boolean to be rejected")
		}
	})

	t.Run("duration", func(t *testing.T) {
		t.Setenv("QUIETGATEWAY_SESSION_TTL", "tomorrow")
		if _, err := Load(nil); err == nil {
			t.Fatal("expected malformed duration to be rejected")
		}
	})

	t.Run("acme staging", func(t *testing.T) {
		t.Setenv("QUIETGATEWAY_ACME_STAGING", "sometimes")
		if _, err := Load(nil); err == nil {
			t.Fatal("expected malformed ACME staging boolean to be rejected")
		}
	})
}

func TestLoadReadsCloudflareACMEConfiguration(t *testing.T) {
	t.Setenv("QUIETGATEWAY_CLOUDFLARE_API_TOKEN", "  cloudflare-test-token  ")
	t.Setenv("QUIETGATEWAY_ACME_STAGING", "true")
	t.Setenv("QUIETGATEWAY_ACME_DNS_RESOLVERS", "9.9.9.9:53, [2606:4700:4700::1111]:53")
	cfg, err := Load(nil)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.CloudflareAPIToken != "cloudflare-test-token" || !cfg.ACMEStaging {
		t.Fatalf("unexpected ACME configuration: token=%q staging=%v", cfg.CloudflareAPIToken, cfg.ACMEStaging)
	}
	if len(cfg.ACMEDNSResolvers) != 2 || cfg.ACMEDNSResolvers[0] != "9.9.9.9:53" || cfg.ACMEDNSResolvers[1] != "[2606:4700:4700::1111]:53" {
		t.Fatalf("unexpected ACME DNS resolvers: %+v", cfg.ACMEDNSResolvers)
	}
}

func TestLoadRejectsInvalidACMEDNSResolver(t *testing.T) {
	t.Setenv("QUIETGATEWAY_ACME_DNS_RESOLVERS", "not-a-resolver")
	if _, err := Load(nil); err == nil {
		t.Fatal("expected invalid ACME DNS resolver to be rejected")
	}
}

func TestLoadRejectsMissingExplicitCABundle(t *testing.T) {
	t.Setenv("QUIETGATEWAY_MANAGE_NGINX", "true")
	t.Setenv("QUIETGATEWAY_NGINX_CA_BUNDLE", "/nonexistent/quietgateway-test-ca.pem")
	if _, err := Load(nil); err == nil {
		t.Fatal("expected missing explicit CA bundle to be rejected")
	}
}

func TestLoadRejectsInvalidTrustedProxy(t *testing.T) {
	t.Setenv("QUIETGATEWAY_TRUSTED_PROXIES", "not-an-ip")
	if _, err := Load(nil); err == nil {
		t.Fatal("expected invalid trusted proxy to be rejected")
	}
}

func TestCommandLineOverridesEnvironment(t *testing.T) {
	t.Setenv("QUIETGATEWAY_LISTEN", "127.0.0.1:9000")
	cfg, err := Load([]string{"--listen", "127.0.0.1:9100"})
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:9100" {
		t.Fatalf("expected flag to override environment, got %q", cfg.ListenAddr)
	}
}
