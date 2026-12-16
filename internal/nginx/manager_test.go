package nginx

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
)

func TestRenderIncludesOnlyEnabledHosts(t *testing.T) {
	hosts := []model.ProxyHost{
		{
			Name:           "Active",
			DomainNames:    []string{"active.example.com", "www.active.example.com"},
			ForwardScheme:  "http",
			ForwardHost:    "127.0.0.1",
			ForwardPort:    8080,
			Enabled:        true,
			AdvancedConfig: "proxy_read_timeout 600s;",
			CustomHeaders: []model.ProxyHeader{
				{Name: "X-Application", Value: "quietgateway"},
			},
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
	if !strings.Contains(output, `proxy_set_header X-Application "quietgateway";`) {
		t.Fatalf("custom header missing from output:\n%s", output)
	}
	if !strings.Contains(output, "proxy_read_timeout 600s;") {
		t.Fatalf("advanced configuration missing from output:\n%s", output)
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

func TestRenderSecuresHTTPSUpstreams(t *testing.T) {
	content, err := render([]model.ProxyHost{{
		Name:          "Secure upstream",
		DomainNames:   []string{"secure.example.com"},
		ForwardScheme: "https",
		ForwardHost:   "backend.internal",
		ForwardPort:   8443,
		Enabled:       true,
	}}, Options{CABundle: "/etc/ssl/test-ca.pem", VerifyUpstreamTLS: true})
	if err != nil {
		t.Fatalf("render configuration: %v", err)
	}
	output := string(content)
	for _, expected := range []string{
		"proxy_ssl_server_name on;",
		`proxy_ssl_name "backend.internal";`,
		"proxy_ssl_verify on;",
		`proxy_ssl_trusted_certificate "/etc/ssl/test-ca.pem";`,
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected %q in output:\n%s", expected, output)
		}
	}
}

func TestRenderTLSProxyHostWithForceSSL(t *testing.T) {
	certificateID := int64(7)
	content, err := Render([]model.ProxyHost{{
		Name:               "TLS host",
		DomainNames:        []string{"app.example.com"},
		ForwardScheme:      "http",
		ForwardHost:        "127.0.0.1",
		ForwardPort:        8080,
		Enabled:            true,
		CertificateID:      &certificateID,
		ForceSSL:           true,
		SSLCertificatePath: "/var/lib/quietgateway/certificates/7/fullchain.pem",
		SSLPrivateKeyPath:  "/var/lib/quietgateway/certificates/7/privkey.pem",
	}})
	if err != nil {
		t.Fatalf("render TLS configuration: %v", err)
	}
	output := string(content)
	for _, expected := range []string{
		"listen 443 ssl;",
		"listen [::]:443 ssl;",
		`ssl_certificate "/var/lib/quietgateway/certificates/7/fullchain.pem";`,
		`ssl_certificate_key "/var/lib/quietgateway/certificates/7/privkey.pem";`,
		"ssl_protocols TLSv1.2 TLSv1.3;",
		"return 301 https://$host$request_uri;",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected %q in TLS output:\n%s", expected, output)
		}
	}
	if strings.Count(output, "proxy_pass http://127.0.0.1:8080;") != 1 {
		t.Fatalf("forced TLS host must only proxy through the HTTPS server:\n%s", output)
	}
	if strings.Count(output, "server_name app.example.com;") != 2 {
		t.Fatalf("expected HTTP redirect and HTTPS server blocks:\n%s", output)
	}
}

func TestRenderTLSProxyHostWithoutForceSSLProxiesBothSchemes(t *testing.T) {
	certificateID := int64(8)
	content, err := Render([]model.ProxyHost{{
		Name:               "TLS optional host",
		DomainNames:        []string{"optional.example.com"},
		ForwardScheme:      "http",
		ForwardHost:        "127.0.0.1",
		ForwardPort:        8080,
		Enabled:            true,
		CertificateID:      &certificateID,
		ForceSSL:           false,
		SSLCertificatePath: "/var/lib/quietgateway/certificates/8/fullchain.pem",
		SSLPrivateKeyPath:  "/var/lib/quietgateway/certificates/8/privkey.pem",
	}})
	if err != nil {
		t.Fatalf("render TLS configuration: %v", err)
	}
	output := string(content)
	if strings.Contains(output, "return 301 https://") {
		t.Fatalf("did not expect a redirect without ForceSSL:\n%s", output)
	}
	if strings.Count(output, "proxy_pass http://127.0.0.1:8080;") != 2 {
		t.Fatalf("expected HTTP and HTTPS proxy locations:\n%s", output)
	}
}

func TestRenderRejectsCertificateWithoutPaths(t *testing.T) {
	certificateID := int64(9)
	_, err := Render([]model.ProxyHost{{
		Name:          "Broken TLS host",
		DomainNames:   []string{"broken.example.com"},
		ForwardScheme: "http",
		ForwardHost:   "127.0.0.1",
		ForwardPort:   8080,
		Enabled:       true,
		CertificateID: &certificateID,
	}})
	if err == nil || !strings.Contains(err.Error(), "without certificate and key paths") {
		t.Fatalf("expected missing certificate path error, got %v", err)
	}
}

func TestRenderAccessListDirectives(t *testing.T) {
	accessListID := int64(3)
	content, err := Render([]model.ProxyHost{{
		Name:          "Protected host",
		DomainNames:   []string{"protected.example.com"},
		ForwardScheme: "http",
		ForwardHost:   "127.0.0.1",
		ForwardPort:   8080,
		Enabled:       true,
		AccessListID:  &accessListID,
		AccessList: &model.AccessList{
			ID:           3,
			Name:         "Office",
			SatisfyAny:   true,
			PassAuth:     false,
			AuthFilePath: "/var/lib/quietgateway/access-lists/3/htpasswd",
			Clients: []model.AccessListClient{
				{Address: "10.0.0.0/8", Directive: "allow"},
				{Address: "10.0.0.9", Directive: "deny"},
			},
			Users: []model.AccessListUser{{Username: "ops", PasswordHash: "{SHA}test"}},
		},
	}})
	if err != nil {
		t.Fatalf("render access list configuration: %v", err)
	}
	output := string(content)
	for _, expected := range []string{
		`auth_basic "Authorization required";`,
		`auth_basic_user_file "/var/lib/quietgateway/access-lists/3/htpasswd";`,
		`proxy_set_header Authorization "";`,
		"allow 10.0.0.0/8;",
		"deny 10.0.0.9;",
		"deny all;",
		"satisfy any;",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected %q in access list output:\n%s", expected, output)
		}
	}
}

func TestRenderAccessListPassAuthAndSatisfyAll(t *testing.T) {
	accessListID := int64(4)
	content, err := Render([]model.ProxyHost{{
		Name:          "Protected host",
		DomainNames:   []string{"protected.example.com"},
		ForwardScheme: "http",
		ForwardHost:   "127.0.0.1",
		ForwardPort:   8080,
		Enabled:       true,
		AccessListID:  &accessListID,
		AccessList: &model.AccessList{
			ID:           4,
			Name:         "Pass auth",
			SatisfyAny:   false,
			PassAuth:     true,
			AuthFilePath: "/var/lib/quietgateway/access-lists/4/htpasswd",
			Clients:      []model.AccessListClient{{Address: "all", Directive: "allow"}},
			Users:        []model.AccessListUser{{Username: "ops", PasswordHash: "{SHA}test"}},
		},
	}})
	if err != nil {
		t.Fatalf("render access list configuration: %v", err)
	}
	output := string(content)
	if !strings.Contains(output, "satisfy all;") || !strings.Contains(output, "allow all;") {
		t.Fatalf("expected satisfy all and allow all:\n%s", output)
	}
	if strings.Contains(output, `proxy_set_header Authorization "";`) {
		t.Fatalf("pass auth must preserve Authorization header:\n%s", output)
	}
}

func TestRenderRejectsAccessListWithoutLoadedData(t *testing.T) {
	accessListID := int64(9)
	_, err := Render([]model.ProxyHost{{
		Name:          "Broken host",
		DomainNames:   []string{"broken.example.com"},
		ForwardScheme: "http",
		ForwardHost:   "127.0.0.1",
		ForwardPort:   8080,
		Enabled:       true,
		AccessListID:  &accessListID,
	}})
	if err == nil || !strings.Contains(err.Error(), "access list") {
		t.Fatalf("expected missing access list error, got %v", err)
	}
}

func TestConfigurationIncludedRequiresExactMarkerLine(t *testing.T) {
	directory := t.TempDir()
	includeDirectory := filepath.Join(directory, "conf.d")
	manager := New("nginx", filepath.Join(directory, "nginx.conf"), includeDirectory, true)
	generatedPath := manager.generatedPath()

	if manager.configurationIncluded("prefix # configuration file " + generatedPath + ": suffix") {
		t.Fatal("marker embedded in another line must not verify inclusion")
	}
	if !manager.configurationIncluded("# configuration file " + generatedPath + ":") {
		t.Fatal("exact nginx configuration marker was not recognized")
	}
}

func TestRenderRejectsHTTPSUpstreamWithoutCABundleWhenVerificationEnabled(t *testing.T) {
	_, err := render([]model.ProxyHost{{
		Name:          "Missing trust store",
		DomainNames:   []string{"missing-store.example.com"},
		ForwardScheme: "https",
		ForwardHost:   "backend.internal",
		ForwardPort:   8443,
		Enabled:       true,
	}}, Options{CABundle: "", VerifyUpstreamTLS: true})
	if err == nil || !strings.Contains(err.Error(), "CA bundle") {
		t.Fatalf("expected missing CA bundle error, got %v", err)
	}
}

func TestRenderAllowsExplicitlyDisabledHTTPSVerificationWithoutCABundle(t *testing.T) {
	content, err := render([]model.ProxyHost{{
		Name:          "Verification disabled",
		DomainNames:   []string{"verification-disabled.example.com"},
		ForwardScheme: "https",
		ForwardHost:   "backend.internal",
		ForwardPort:   8443,
		Enabled:       true,
	}}, Options{CABundle: "", VerifyUpstreamTLS: false})
	if err != nil {
		t.Fatalf("render configuration: %v", err)
	}
	output := string(content)
	if !strings.Contains(output, "proxy_ssl_verify off;") {
		t.Fatalf("expected upstream verification to be disabled:\n%s", output)
	}
	if strings.Contains(output, "proxy_ssl_trusted_certificate") {
		t.Fatalf("did not expect a trusted certificate directive:\n%s", output)
	}
}

func TestConfigurationMarkerDetectorHandlesSplitWrites(t *testing.T) {
	directory := t.TempDir()
	includeDirectory := filepath.Join(directory, "conf.d")
	manager := New("nginx", filepath.Join(directory, "nginx.conf"), includeDirectory, true)
	detector := newConfigurationMarkerDetector(manager.generatedPath())
	marker := "# configuration file " + manager.generatedPath() + ":\n"

	if _, err := detector.Write([]byte(marker[:20])); err != nil {
		t.Fatalf("write first marker fragment: %v", err)
	}
	if _, err := detector.Write([]byte(marker[20:])); err != nil {
		t.Fatalf("write second marker fragment: %v", err)
	}
	detector.finish()
	if !detector.found {
		t.Fatal("expected split configuration marker to be recognized")
	}
}

func TestDiagnosticBufferIsBoundedAndDetectsSplitWarnings(t *testing.T) {
	buffer := &diagnosticBuffer{limit: 32}
	if _, err := buffer.Write([]byte("conflicting server ")); err != nil {
		t.Fatalf("write first diagnostic fragment: %v", err)
	}
	if _, err := buffer.Write([]byte("name ignored")); err != nil {
		t.Fatalf("write second diagnostic fragment: %v", err)
	}
	if buffer.blockingWarning != "conflicting server name" {
		t.Fatalf("expected split warning to be detected, got %q", buffer.blockingWarning)
	}

	large := &diagnosticBuffer{limit: 16}
	if _, err := large.Write([]byte(strings.Repeat("x", 100))); err != nil {
		t.Fatalf("write oversized diagnostic: %v", err)
	}
	output := large.String()
	if len(output) > 64 || !strings.Contains(output, "diagnostic output truncated") {
		t.Fatalf("expected bounded diagnostic output, got %q", output)
	}
}

func TestDuplicateMIMETypeWarningIsNotBlocking(t *testing.T) {
	warning := "nginx: [warn] duplicate MIME type text/html"
	if blockingNginxWarning(warning) != "" {
		t.Fatalf("duplicate MIME warning must not block configuration: %q", blockingNginxWarning(warning))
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
	script := "#!/bin/sh\nif [ \"$1\" = \"-t\" ] || [ \"$1\" = \"-T\" ]; then echo 'sensitive expanded configuration content'; echo 'invalid configuration' >&2; exit 1; fi\nexit 0\n"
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
	if strings.Contains(err.Error(), "sensitive expanded configuration content") {
		t.Fatalf("nginx diagnostic leaked expanded configuration: %v", err)
	}

	current, readErr := os.ReadFile(generatedPath)
	if readErr != nil {
		t.Fatalf("read restored configuration: %v", readErr)
	}
	if string(current) != string(previous) {
		t.Fatalf("previous configuration was not restored:\n%s", current)
	}
}

func TestApplyRestoresPreviousConfigurationAfterReloadFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX shell script")
	}

	directory := t.TempDir()
	includeDirectory := filepath.Join(directory, "conf.d")
	if err := os.MkdirAll(includeDirectory, 0o750); err != nil {
		t.Fatalf("create include directory: %v", err)
	}
	generatedPath := filepath.Join(includeDirectory, generatedFileName)
	previous := []byte("# previous valid configuration\n")
	if err := os.WriteFile(generatedPath, previous, 0o640); err != nil {
		t.Fatalf("write previous configuration: %v", err)
	}

	fakeNginx := filepath.Join(directory, "nginx")
	script := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"-T\" ]; then echo '# configuration file %s:'; exit 0; fi\nif [ \"$1\" = \"-s\" ]; then echo 'reload failed' >&2; exit 1; fi\nexit 0\n", generatedPath)
	if err := os.WriteFile(fakeNginx, []byte(script), 0o750); err != nil {
		t.Fatalf("write fake nginx: %v", err)
	}

	manager := New(fakeNginx, filepath.Join(directory, "nginx.conf"), includeDirectory, true)
	err := manager.Apply(context.Background(), []model.ProxyHost{{
		Name:          "Valid host",
		DomainNames:   []string{"valid.example.com"},
		ForwardScheme: "http",
		ForwardHost:   "127.0.0.1",
		ForwardPort:   8080,
		Enabled:       true,
	}})
	if err == nil {
		t.Fatal("expected nginx reload to fail")
	}
	current, readErr := os.ReadFile(generatedPath)
	if readErr != nil {
		t.Fatalf("read restored configuration: %v", readErr)
	}
	if string(current) != string(previous) {
		t.Fatalf("previous configuration was not restored after reload failure:\n%s", current)
	}
	if manager.Status().LastError == "" {
		t.Fatal("expected reload failure to be recorded in nginx status")
	}
}

func TestApplyRestoresPublishedStateAfterReloadFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX shell script")
	}

	directory := t.TempDir()
	includeDirectory := filepath.Join(directory, "conf.d")
	if err := os.MkdirAll(includeDirectory, 0o750); err != nil {
		t.Fatalf("create include directory: %v", err)
	}
	generatedPath := filepath.Join(includeDirectory, generatedFileName)
	failureMarker := filepath.Join(directory, "reload-fail")
	fakeNginx := filepath.Join(directory, "nginx")
	script := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"-T\" ]; then echo '# configuration file %s:'; exit 0; fi\nif [ \"$1\" = \"-s\" ] && [ -f '%s' ]; then echo 'reload failed' >&2; exit 1; fi\nexit 0\n", generatedPath, failureMarker)
	if err := os.WriteFile(fakeNginx, []byte(script), 0o750); err != nil {
		t.Fatalf("write fake nginx: %v", err)
	}

	manager := New(fakeNginx, filepath.Join(directory, "nginx.conf"), includeDirectory, true)
	first := []model.ProxyHost{{
		Name:          "Published host",
		DomainNames:   []string{"published.example.com"},
		ForwardScheme: "http",
		ForwardHost:   "127.0.0.1",
		ForwardPort:   8080,
		Enabled:       true,
	}}
	if err := manager.Apply(context.Background(), first); err != nil {
		t.Fatalf("initial nginx apply: %v", err)
	}
	before := manager.Status()
	publishedContent, err := os.ReadFile(generatedPath)
	if err != nil {
		t.Fatalf("read published configuration: %v", err)
	}
	if err := os.WriteFile(failureMarker, []byte("fail"), 0o600); err != nil {
		t.Fatalf("create reload failure marker: %v", err)
	}

	second := []model.ProxyHost{{
		Name:          "Unpublished host",
		DomainNames:   []string{"unpublished.example.com"},
		ForwardScheme: "http",
		ForwardHost:   "127.0.0.1",
		ForwardPort:   8081,
		Enabled:       true,
	}}
	if err := manager.Apply(context.Background(), second); err == nil {
		t.Fatal("expected nginx reload failure")
	}
	current, err := os.ReadFile(generatedPath)
	if err != nil {
		t.Fatalf("read restored configuration: %v", err)
	}
	if string(current) != string(publishedContent) {
		t.Fatalf("reload failure did not restore published configuration:\n%s", current)
	}
	after := manager.Status()
	if !after.IncludeVerified {
		t.Fatal("reload failure lost published include verification state")
	}
	if after.LastError == "" || after.Ready {
		t.Fatalf("expected reload failure status to be reported without ready state: %+v", after)
	}
	if after.LastAppliedAt == nil || before.LastAppliedAt == nil || !after.LastAppliedAt.Equal(*before.LastAppliedAt) {
		t.Fatalf("reload failure changed last applied timestamp: before=%+v after=%+v", before, after)
	}

	if err := os.Remove(failureMarker); err != nil {
		t.Fatalf("remove reload failure marker: %v", err)
	}
	if err := manager.Apply(context.Background(), second); err != nil {
		t.Fatalf("apply after reload recovery: %v", err)
	}
	recovered := manager.Status()
	if recovered.LastError != "" || !recovered.Ready {
		t.Fatalf("expected recovered nginx status, got %+v", recovered)
	}
	if recovered.LastAppliedAt == nil || !recovered.LastAppliedAt.After(*before.LastAppliedAt) {
		t.Fatalf("successful recovery did not update last applied timestamp: %+v", recovered)
	}
}

func TestApplyTimeoutTerminatesNginxCommandGroup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX shell script and process groups")
	}

	directory := t.TempDir()
	includeDirectory := filepath.Join(directory, "conf.d")
	if err := os.MkdirAll(includeDirectory, 0o750); err != nil {
		t.Fatalf("create include directory: %v", err)
	}
	fakeNginx := filepath.Join(directory, "nginx")
	script := "#!/bin/sh\nif [ \"$1\" = \"-T\" ]; then sleep 5 & wait; fi\nexit 0\n"
	if err := os.WriteFile(fakeNginx, []byte(script), 0o750); err != nil {
		t.Fatalf("write fake nginx: %v", err)
	}

	manager := New(fakeNginx, filepath.Join(directory, "nginx.conf"), includeDirectory, true)
	timeoutCtx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	err := manager.Apply(timeoutCtx, []model.ProxyHost{{
		Name:          "Timed out host",
		DomainNames:   []string{"timeout.example.com"},
		ForwardScheme: "http",
		ForwardHost:   "127.0.0.1",
		ForwardPort:   8080,
		Enabled:       true,
	}})
	if err == nil {
		t.Fatal("expected timed out nginx test to fail")
	}
	if elapsed := time.Since(started); elapsed > 1500*time.Millisecond {
		t.Fatalf("nginx timeout cleanup took too long: %s", elapsed)
	}
}

func TestApplyVerifiesGeneratedConfigurationIsIncluded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX shell script")
	}

	directory := t.TempDir()
	includeDirectory := filepath.Join(directory, "conf.d")
	if err := os.MkdirAll(includeDirectory, 0o750); err != nil {
		t.Fatalf("create include directory: %v", err)
	}
	generatedPath := filepath.Join(includeDirectory, generatedFileName)

	fakeNginx := filepath.Join(directory, "nginx")
	script := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"-T\" ]; then echo '# configuration file %s:'; echo '# duplicate is valid configuration content'; exit 0; fi\nexit 0\n", generatedPath)
	if err := os.WriteFile(fakeNginx, []byte(script), 0o750); err != nil {
		t.Fatalf("write fake nginx: %v", err)
	}

	manager := New(fakeNginx, filepath.Join(directory, "nginx.conf"), includeDirectory, true)
	err := manager.Apply(context.Background(), []model.ProxyHost{{
		Name:          "Valid host",
		DomainNames:   []string{"valid.example.com"},
		ForwardScheme: "http",
		ForwardHost:   "127.0.0.1",
		ForwardPort:   8080,
		Enabled:       true,
	}})
	if err != nil {
		t.Fatalf("apply nginx configuration: %v", err)
	}
	status := manager.Status()
	if !status.IncludeVerified || !status.Ready || status.LastError != "" {
		t.Fatalf("unexpected nginx status: %+v", status)
	}
}

func TestValidateUsesIsolatedStagingWithoutTouchingPublishedConfiguration(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX shell script")
	}

	directory := t.TempDir()
	includeDirectory := filepath.Join(directory, "conf.d")
	if err := os.MkdirAll(includeDirectory, 0o750); err != nil {
		t.Fatalf("create include directory: %v", err)
	}
	generatedPath := filepath.Join(includeDirectory, generatedFileName)
	previous := []byte("# published configuration\nserver { listen 80; server_name published.example.com; }\n")
	if err := os.WriteFile(generatedPath, previous, 0o640); err != nil {
		t.Fatalf("write published configuration: %v", err)
	}
	otherInclude := filepath.Join(includeDirectory, "other.conf")
	if err := os.WriteFile(otherInclude, []byte("# other include\n"), 0o640); err != nil {
		t.Fatalf("write other include: %v", err)
	}
	mainConfig := filepath.Join(directory, "nginx.conf")
	mainContent := fmt.Sprintf("events {}\nhttp {\n    include %s/*.conf;\n}\n", includeDirectory)
	if err := os.WriteFile(mainConfig, []byte(mainContent), 0o600); err != nil {
		t.Fatalf("write main configuration: %v", err)
	}

	fakeNginx := filepath.Join(directory, "nginx")
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" != "-T" ]; then exit 0; fi
if [ "$3" = "%s" ]; then echo 'live main config used for staging' >&2; exit 1; fi
include_line=$(grep 'include ' "$3" | head -n 1)
staged_dir=$(printf '%%s' "$include_line" | sed -e 's/^[[:space:]]*include[[:space:]]*//' -e 's/\/\*\.conf;$//')
staged_generated="$staged_dir/quietgateway.conf"
if [ "$staged_generated" = "%s" ]; then echo 'live candidate path used' >&2; exit 1; fi
if [ ! -f "$staged_generated" ]; then echo 'staged candidate missing' >&2; exit 1; fi
if [ ! -e "$staged_dir/other.conf" ]; then echo 'other include not staged' >&2; exit 1; fi
if ! grep -q 'valid.example.com' "$staged_generated"; then echo 'candidate content missing' >&2; exit 1; fi
if ! grep -q 'published.example.com' "%s"; then echo 'published configuration was overwritten' >&2; exit 1; fi
if [ -e "%s/.quietgateway-fail" ]; then echo 'invalid candidate' >&2; exit 1; fi
echo "# configuration file $staged_generated:"
`, mainConfig, generatedPath, generatedPath, directory)
	if err := os.WriteFile(fakeNginx, []byte(script), 0o750); err != nil {
		t.Fatalf("write fake nginx: %v", err)
	}

	manager := New(fakeNginx, mainConfig, includeDirectory, true)
	hosts := []model.ProxyHost{{
		Name:          "Valid host",
		DomainNames:   []string{"valid.example.com"},
		ForwardScheme: "http",
		ForwardHost:   "127.0.0.1",
		ForwardPort:   8080,
		Enabled:       true,
	}}
	if err := manager.Validate(context.Background(), hosts); err != nil {
		t.Fatalf("validate staged nginx candidate: %v", err)
	}
	current, err := os.ReadFile(generatedPath)
	if err != nil {
		t.Fatalf("read published configuration: %v", err)
	}
	if string(current) != string(previous) {
		t.Fatalf("staged validation changed published configuration:\n%s", current)
	}
	if manager.Status().IncludeVerified {
		t.Fatal("candidate validation must not claim the live configuration was verified")
	}

	if err := os.WriteFile(filepath.Join(directory, ".quietgateway-fail"), []byte("fail"), 0o600); err != nil {
		t.Fatalf("create failure marker: %v", err)
	}
	if err := manager.Validate(context.Background(), hosts); err == nil {
		t.Fatal("expected staged candidate validation to fail")
	}
	current, err = os.ReadFile(generatedPath)
	if err != nil {
		t.Fatalf("read published configuration after failure: %v", err)
	}
	if string(current) != string(previous) {
		t.Fatalf("failed staged validation changed published configuration:\n%s", current)
	}
}

func TestRewriteIncludeDirectivesOnlyRewritesActiveIncludeArguments(t *testing.T) {
	content := []byte("events {}\nhttp {\n    # include /srv/nginx/conf.d/*.conf;\n    include \"/srv/nginx/conf.d/*.conf\";\n    include /srv/nginx/conf.d/extra.conf;\n    include /srv/nginx/conf.d-other/*.conf;\n}\n")
	rewritten, count, err := rewriteIncludeDirectives(content, "/srv/nginx/nginx.conf", "/srv/nginx/conf.d", "/tmp/stage/conf.d")
	if err != nil {
		t.Fatalf("rewrite include directives: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected 2 rewritten includes, got %d:\n%s", count, rewritten)
	}
	output := string(rewritten)
	if !strings.Contains(output, "# include /srv/nginx/conf.d/*.conf;") {
		t.Fatalf("comment was rewritten:\n%s", output)
	}
	if !strings.Contains(output, `include "/tmp/stage/conf.d/*.conf";`) {
		t.Fatalf("quoted include was not rewritten:\n%s", output)
	}
	if !strings.Contains(output, "include /tmp/stage/conf.d/extra.conf;") {
		t.Fatalf("exact include was not rewritten:\n%s", output)
	}
	if !strings.Contains(output, "include /srv/nginx/conf.d-other/*.conf;") {
		t.Fatalf("unrelated sibling directory was rewritten:\n%s", output)
	}
	if _, count, err := rewriteIncludeDirectives([]byte("events {}\nhttp {}\n"), "/srv/nginx/nginx.conf", "/srv/nginx/conf.d", "/tmp/stage/conf.d"); err != nil || count != 0 {
		t.Fatalf("expected no replacements and no error, got count=%d err=%v", count, err)
	}
}

func TestApplyPreservesPublishedIncludeStateAfterFailedCandidate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX shell script")
	}

	directory := t.TempDir()
	includeDirectory := filepath.Join(directory, "conf.d")
	if err := os.MkdirAll(includeDirectory, 0o750); err != nil {
		t.Fatalf("create include directory: %v", err)
	}
	generatedPath := filepath.Join(includeDirectory, generatedFileName)
	failureMarker := filepath.Join(directory, "fail")

	fakeNginx := filepath.Join(directory, "nginx")
	script := fmt.Sprintf("#!/bin/sh\nif [ -f '%s' ]; then echo 'invalid configuration' >&2; exit 1; fi\nif [ \"$1\" = \"-T\" ]; then echo '# configuration file %s:'; exit 0; fi\nexit 0\n", failureMarker, generatedPath)
	if err := os.WriteFile(fakeNginx, []byte(script), 0o750); err != nil {
		t.Fatalf("write fake nginx: %v", err)
	}

	manager := New(fakeNginx, filepath.Join(directory, "nginx.conf"), includeDirectory, true)
	hosts := []model.ProxyHost{{
		Name:          "Valid host",
		DomainNames:   []string{"valid.example.com"},
		ForwardScheme: "http",
		ForwardHost:   "127.0.0.1",
		ForwardPort:   8080,
		Enabled:       true,
	}}
	if err := manager.Apply(context.Background(), hosts); err != nil {
		t.Fatalf("initial nginx apply: %v", err)
	}
	before := manager.Status()
	if err := os.WriteFile(failureMarker, []byte("fail"), 0o600); err != nil {
		t.Fatalf("create failure marker: %v", err)
	}
	if err := manager.Apply(context.Background(), hosts); err == nil {
		t.Fatal("expected later nginx validation to fail")
	}
	after := manager.Status()
	if !after.IncludeVerified {
		t.Fatal("published include verification must be restored after candidate rollback")
	}
	if after.LastError == "" || after.Ready {
		t.Fatalf("expected failed candidate to be reported without marking nginx ready: %+v", after)
	}
	if after.LastAppliedAt == nil || before.LastAppliedAt == nil || !after.LastAppliedAt.Equal(*before.LastAppliedAt) {
		t.Fatalf("failed candidate changed last applied timestamp: before=%+v after=%+v", before, after)
	}
}

func TestApplyRejectsBlockingNginxWarnings(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX shell script")
	}

	directory := t.TempDir()
	includeDirectory := filepath.Join(directory, "conf.d")
	if err := os.MkdirAll(includeDirectory, 0o750); err != nil {
		t.Fatalf("create include directory: %v", err)
	}
	generatedPath := filepath.Join(includeDirectory, generatedFileName)

	fakeNginx := filepath.Join(directory, "nginx")
	script := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"-T\" ]; then echo '# configuration file %s:'; echo 'nginx: [warn] conflicting server name ignored' >&2; exit 0; fi\nexit 0\n", generatedPath)
	if err := os.WriteFile(fakeNginx, []byte(script), 0o750); err != nil {
		t.Fatalf("write fake nginx: %v", err)
	}

	manager := New(fakeNginx, filepath.Join(directory, "nginx.conf"), includeDirectory, true)
	err := manager.Apply(context.Background(), []model.ProxyHost{{
		Name:          "Conflicting host",
		DomainNames:   []string{"conflict.example.com"},
		ForwardScheme: "http",
		ForwardHost:   "127.0.0.1",
		ForwardPort:   8080,
		Enabled:       true,
	}})
	if err == nil {
		t.Fatal("expected blocking nginx warning to fail validation")
	}
	if !strings.Contains(err.Error(), "conflicting server name") {
		t.Fatalf("expected warning in error, got %v", err)
	}
}
