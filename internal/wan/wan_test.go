package wan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/store/sqlite"
)

func validConfig() model.WANConfig {
	return model.WANConfig{
		Enabled:           true,
		EthernetInterface: "ens19",
		PPPInterface:      "ppp0",
		Username:          "user@isp",
		MTU:               1492,
		DefaultRoute:      true,
	}
}

func TestCandidateEthernetInterface(t *testing.T) {
	for _, good := range []string{"ens18", "ens19", "eth0", "enp3s0", "bond0", "vmbr0", "ens18.100"} {
		if !candidateEthernetInterface(good) {
			t.Fatalf("%q should be a candidate", good)
		}
	}
	for _, bad := range []string{"", "ppp0", "ppp1", "docker0", "br-6f86", "veth12", "tailscale0", "tun0", "tap0", "wg0", "lo"} {
		if candidateEthernetInterface(bad) {
			t.Fatalf("%q must not be a candidate", bad)
		}
	}
}

func TestValidateRejectsBadValues(t *testing.T) {
	cases := map[string]func(*model.WANConfig){
		"bad ethernet":   func(c *model.WANConfig) { c.EthernetInterface = "ens 19" },
		"loopback":       func(c *model.WANConfig) { c.EthernetInterface = "lo" },
		"bad ppp iface":  func(c *model.WANConfig) { c.PPPInterface = "tun0" },
		"empty username": func(c *model.WANConfig) { c.Username = "" },
		"newline user":   func(c *model.WANConfig) { c.Username = "a\nb" },
		"bad mtu low":    func(c *model.WANConfig) { c.MTU = 100 },
		"bad mtu high":   func(c *model.WANConfig) { c.MTU = 2000 },
		"newline svc":    func(c *model.WANConfig) { c.ServiceName = "a\nb" },
	}
	for name, mutate := range cases {
		cfg := validConfig()
		mutate(&cfg)
		if err := Validate(cfg); err == nil {
			t.Fatalf("%s: expected validation error", name)
		}
	}
	if err := Validate(validConfig()); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	// Disabled config with empty fields is acceptable.
	empty := model.WANConfig{Enabled: false, PPPInterface: "ppp0", MTU: 1492}
	if err := Validate(empty); err != nil {
		t.Fatalf("disabled empty config rejected: %v", err)
	}
}

func TestRenderPeerFile(t *testing.T) {
	cfg := validConfig()
	cfg.ServiceName = "my service"
	rendered, err := RenderPeerFile(cfg)
	if err != nil {
		t.Fatalf("render peer file: %v", err)
	}
	for _, expected := range []string{
		"plugin rp-pppoe.so",
		"nic-ens19",
		`user "user@isp"`,
		"noauth",
		"hide-password",
		"mtu 1492",
		"mru 1492",
		"unit 0",
		"defaultroute",
		"replacedefaultroute",
		"persist",
		"lcp-echo-interval 20",
		"lcp-echo-failure 3",
		"holdoff 10",
		"maxfail 0",
		`rp_pppoe_service "my service"`,
	} {
		if !strings.Contains(rendered, expected) {
			t.Fatalf("peer file missing %q:\n%s", expected, rendered)
		}
	}
	cfg.DefaultRoute = false
	rendered, _ = RenderPeerFile(cfg)
	if !strings.Contains(rendered, "nodefaultroute") {
		t.Fatal("nodefaultroute expected when DefaultRoute is false")
	}
	if strings.Contains(rendered, "replacedefaultroute") {
		t.Fatal("replacedefaultroute must not be present when DefaultRoute is false")
	}
}

func TestManagedPPPDCommandDetection(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"/usr/sbin/pppd", "call", "quietgateway-wan"}, true},
		{[]string{"pppd", "call", "quietgateway-wan", "nodetach"}, true},
		{[]string{"/usr/sbin/pppd", "call", "dsl-provider"}, false},
		{[]string{"/usr/sbin/pppd"}, false},
		{[]string{"/usr/bin/ping", "call", "quietgateway-wan"}, false},
	}
	for _, tc := range cases {
		if got := isManagedPPPDCommand(tc.args); got != tc.want {
			t.Fatalf("isManagedPPPDCommand(%v) = %v, want %v", tc.args, got, tc.want)
		}
	}
}

func TestRenderChapSecretsPreservesExistingEntries(t *testing.T) {
	existing := "# existing isp entry\n\"other\" * \"secret\"\n"
	updated, err := RenderChapSecrets(existing, `user"x`, `p@ss"word`)
	if err != nil {
		t.Fatalf("render chap secrets: %v", err)
	}
	if !strings.Contains(updated, `"other" * "secret"`) {
		t.Fatal("existing chap-secrets entries must be preserved")
	}
	if !strings.Contains(updated, ChapSecretsBegin) || !strings.Contains(updated, ChapSecretsEnd) {
		t.Fatal("managed block markers missing")
	}
	if !strings.Contains(updated, `"user\"x" * "p@ss\"word"`) {
		t.Fatalf("escaped managed block missing:\n%s", updated)
	}
	// Re-rendering replaces the block instead of duplicating it.
	again, err := RenderChapSecrets(updated, "user@isp", "newpass")
	if err != nil {
		t.Fatalf("re-render: %v", err)
	}
	if strings.Count(again, ChapSecretsBegin) != 1 || strings.Contains(again, `"user\"x"`) {
		t.Fatalf("managed block not replaced:\n%s", again)
	}
	if strings.Contains(again, "newpass\n"+ChapSecretsBegin) == false && !strings.Contains(again, `"user@isp" * "newpass"`) {
		t.Fatalf("new credentials missing:\n%s", again)
	}
	if _, err := RenderChapSecrets(existing, "u", "bad\npass"); err == nil {
		t.Fatal("newline in password must be rejected")
	}
}

func newService(t *testing.T) (*Service, *FakeBackend, string) {
	t.Helper()
	dataDir := t.TempDir()
	database, err := sqlite.Open(dataDir)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	if err := database.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	backend := NewFakeBackend()
	return NewService(database, backend, dataDir, nil), backend, dataDir
}

func TestServiceSaveConfigStoresPasswordAndApplies(t *testing.T) {
	service, backend, dataDir := newService(t)
	ctx := context.Background()

	saved, status, err := service.SaveConfig(ctx, validConfig(), "secretpw")
	if err != nil {
		t.Fatalf("save config: %v", err)
	}
	if !saved.HasPassword || !status.PasswordSet {
		t.Fatalf("password state not reflected: cfg=%+v status=%+v", saved, status)
	}
	applied, ups, downs, lastPass, lastCfg := backend.Snapshot()
	if applied != 1 || ups != 1 || downs != 0 || lastPass != "secretpw" {
		t.Fatalf("backend calls wrong: applied=%d ups=%d downs=%d pass=%q", applied, ups, downs, lastPass)
	}
	if lastCfg == nil || lastCfg.EthernetInterface != "ens19" {
		t.Fatalf("applied config mismatch: %+v", lastCfg)
	}

	// Password secret file: 0600 and outside SQLite.
	info, err := os.Stat(filepath.Join(dataDir, "secrets", "pppoe-password"))
	if err != nil {
		t.Fatalf("password file must exist: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("password file must be 0600, got %o", info.Mode().Perm())
	}

	// Empty password keeps the stored secret.
	cfg2 := validConfig()
	cfg2.Enabled = false
	cfg2.Username = "user2@isp"
	saved, _, err = service.SaveConfig(ctx, cfg2, "")
	if err != nil {
		t.Fatalf("save without password: %v", err)
	}
	if !saved.HasPassword {
		t.Fatal("empty password must keep existing secret")
	}
	_, ups2, downs2, lastPass2, _ := backend.Snapshot()
	if downs2 != 1 || lastPass2 != "secretpw" || ups2 != 1 {
		t.Fatalf("disable must call down with preserved password: ups=%d downs=%d pass=%q", ups2, downs2, lastPass2)
	}
}

func TestServiceUpRequiresPasswordAndHonoursError(t *testing.T) {
	service, backend, _ := newService(t)
	ctx := context.Background()

	if _, err := service.Up(ctx); err == nil {
		t.Fatal("Up without config/password must fail")
	}

	if _, _, err := service.SaveConfig(ctx, validConfig(), "secretpw"); err != nil {
		t.Fatalf("save: %v", err)
	}
	backend.SetUpError(context.DeadlineExceeded)
	if _, err := service.Up(ctx); err == nil {
		t.Fatal("Up must surface backend error")
	}
}

func TestAutoConnectStartsEnabledLink(t *testing.T) {
	service, backend, _ := newService(t)
	ctx := context.Background()

	cfg := validConfig()
	cfg.Enabled = false
	if _, _, err := service.SaveConfig(ctx, cfg, "secretpw"); err != nil {
		t.Fatalf("save disabled config: %v", err)
	}
	enabled := validConfig()
	enabled.Enabled = true
	if err := service.store.SaveWANConfig(ctx, enabled); err != nil {
		t.Fatalf("save enabled config: %v", err)
	}
	service.AutoConnect(ctx)
	_, ups, _, lastPass, _ := backend.Snapshot()
	if ups != 1 || lastPass != "secretpw" {
		t.Fatalf("autoconnect must start once with stored password: ups=%d pass=%q", ups, lastPass)
	}

	// Disabled config must not start anything.
	disabledService, disabledBackend, _ := newService(t)
	if _, _, err := disabledService.SaveConfig(ctx, cfg, "secretpw"); err != nil {
		t.Fatalf("save disabled config: %v", err)
	}
	disabledService.AutoConnect(ctx)
	if _, ups, _, _, _ := disabledBackend.Snapshot(); ups != 0 {
		t.Fatalf("disabled config must not autoconnect, ups=%d", ups)
	}
}

func TestServiceStatusReportsUnsupportedPlatform(t *testing.T) {
	service, backend, _ := newService(t)
	backend.SetAvailable(ErrUnavailable)
	status, err := service.Status(context.Background())
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if status.PlatformSupported {
		t.Fatal("platform must not be supported")
	}
}
