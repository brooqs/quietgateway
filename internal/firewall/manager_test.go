package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/store"
)

// fakeExecutor records applied rulesets and can be made to fail.
type fakeExecutor struct {
	mu        sync.Mutex
	applied   []string
	deleted   int
	flushed   int
	applyErr  error
	available error
}

func (f *fakeExecutor) Available(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.available
}

func (f *fakeExecutor) Apply(ctx context.Context, ruleset string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.applyErr != nil {
		return f.applyErr
	}
	f.applied = append(f.applied, ruleset)
	return nil
}

func (f *fakeExecutor) Delete(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleted++
	return nil
}

func (f *fakeExecutor) FlushSSHSets(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.flushed++
	return nil
}

func (f *fakeExecutor) snapshot() (int, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.applied), f.deleted, f.flushed
}

func (f *fakeExecutor) setApplyError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applyErr = err
}

// fakeStore is a minimal in-memory store.Store covering the firewall and
// wireguard config reads the manager needs.
type fakeStore struct {
	mu     sync.Mutex
	wg     model.WireGuardConfig
	fw     model.FirewallState
	saved  int
	failFP map[string]error
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		wg: model.WireGuardConfig{
			InterfaceName: "quietgateway0",
			ListenPort:    21820,
			SubnetCIDR:    "10.253.0.0/24",
		},
		failFP: map[string]error{},
	}
}

func (s *fakeStore) GetWireGuardConfig(ctx context.Context) (model.WireGuardConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.wg, nil
}

func (s *fakeStore) SaveWireGuardConfig(ctx context.Context, cfg model.WireGuardConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.wg = cfg
	return nil
}

func (s *fakeStore) GetFirewallState(ctx context.Context) (model.FirewallState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.failFP["get"]; err != nil {
		return model.FirewallState{}, err
	}
	if s.fw.Mode == "" {
		// Mirror the sqlite default behavior for an absent row.
		return model.FirewallState{Mode: "local", SSHPort: 22}, nil
	}
	return s.fw, nil
}

func (s *fakeStore) SaveFirewallState(ctx context.Context, state model.FirewallState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.failFP["save"]; err != nil {
		return err
	}
	if state.CreatedAt.IsZero() {
		state.CreatedAt = time.Now().UTC()
	}
	s.fw = state
	s.saved++
	return nil
}

// Unused store methods panic to surface accidental use in tests.
func (s *fakeStore) Migrate(ctx context.Context) error { return errors.New("not implemented") }
func (s *fakeStore) BootstrapAdmin(ctx context.Context, a, b, c string) (bool, error) {
	return false, errors.New("not implemented")
}
func (s *fakeStore) UserByEmail(ctx context.Context, email string) (model.User, error) {
	return model.User{}, errors.New("not implemented")
}
func (s *fakeStore) ChangePassword(ctx context.Context, i int64, a, b, c string, t time.Time) error {
	return errors.New("not implemented")
}
func (s *fakeStore) ResetPassword(ctx context.Context, e, p string) error {
	return errors.New("not implemented")
}
func (s *fakeStore) CreateSession(ctx context.Context, h string, uid, cv int64, t time.Time) error {
	return errors.New("not implemented")
}
func (s *fakeStore) UserBySessionHash(ctx context.Context, h string) (model.User, error) {
	return model.User{}, errors.New("not implemented")
}
func (s *fakeStore) DeleteSession(ctx context.Context, h string) error {
	return errors.New("not implemented")
}
func (s *fakeStore) ListProxyHosts(ctx context.Context) ([]model.ProxyHost, error) {
	return nil, errors.New("not implemented")
}
func (s *fakeStore) ProxyHostByID(ctx context.Context, id int64) (model.ProxyHost, error) {
	return model.ProxyHost{}, errors.New("not implemented")
}
func (s *fakeStore) CreateProxyHost(ctx context.Context, h model.ProxyHost) (model.ProxyHost, error) {
	return h, errors.New("not implemented")
}
func (s *fakeStore) UpdateProxyHost(ctx context.Context, h model.ProxyHost) (model.ProxyHost, error) {
	return h, errors.New("not implemented")
}
func (s *fakeStore) DeleteProxyHost(ctx context.Context, id int64) error {
	return errors.New("not implemented")
}
func (s *fakeStore) ListEdgeNodes(ctx context.Context) ([]model.EdgeNode, error) {
	return nil, errors.New("not implemented")
}
func (s *fakeStore) EdgeNodeByID(ctx context.Context, id int64) (model.EdgeNode, error) {
	return model.EdgeNode{}, errors.New("not implemented")
}
func (s *fakeStore) CreateEdgeNode(ctx context.Context, n model.EdgeNode) (model.EdgeNode, error) {
	return n, errors.New("not implemented")
}
func (s *fakeStore) UpdateEdgeNode(ctx context.Context, n model.EdgeNode) error {
	return errors.New("not implemented")
}
func (s *fakeStore) DeleteEdgeNode(ctx context.Context, id int64) error {
	return errors.New("not implemented")
}
func (s *fakeStore) GetSetting(ctx context.Context, key string) (string, error) {
	return "", errors.New("not implemented")
}
func (s *fakeStore) SetSetting(ctx context.Context, key, value string) error {
	return errors.New("not implemented")
}
func (s *fakeStore) ListAccessLists(ctx context.Context) ([]model.AccessList, error) {
	return nil, errors.New("not implemented")
}
func (s *fakeStore) AccessListByID(ctx context.Context, id int64) (model.AccessList, error) {
	return model.AccessList{}, errors.New("not implemented")
}
func (s *fakeStore) CreateAccessList(ctx context.Context, a model.AccessList) (model.AccessList, error) {
	return a, errors.New("not implemented")
}
func (s *fakeStore) UpdateAccessList(ctx context.Context, a model.AccessList) (model.AccessList, error) {
	return a, errors.New("not implemented")
}
func (s *fakeStore) DeleteAccessList(ctx context.Context, id int64) error {
	return errors.New("not implemented")
}
func (s *fakeStore) ListCertificates(ctx context.Context) ([]model.Certificate, error) {
	return nil, errors.New("not implemented")
}
func (s *fakeStore) CertificateByID(ctx context.Context, id int64) (model.Certificate, error) {
	return model.Certificate{}, errors.New("not implemented")
}
func (s *fakeStore) CreateCertificate(ctx context.Context, c model.Certificate) (model.Certificate, error) {
	return c, errors.New("not implemented")
}
func (s *fakeStore) UpdateCertificate(ctx context.Context, c model.Certificate) (model.Certificate, error) {
	return c, errors.New("not implemented")
}
func (s *fakeStore) DeleteCertificate(ctx context.Context, id int64) error {
	return errors.New("not implemented")
}
func (s *fakeStore) ListDueCertificates(ctx context.Context, before time.Time) ([]model.Certificate, error) {
	return nil, errors.New("not implemented")
}
func (s *fakeStore) ListWireGuardPeers(ctx context.Context) ([]model.WireGuardPeer, error) {
	return nil, errors.New("not implemented")
}
func (s *fakeStore) WireGuardPeerByID(ctx context.Context, id int64) (model.WireGuardPeer, error) {
	return model.WireGuardPeer{}, errors.New("not implemented")
}
func (s *fakeStore) CreateWireGuardPeer(ctx context.Context, p model.WireGuardPeer) (model.WireGuardPeer, error) {
	return p, errors.New("not implemented")
}
func (s *fakeStore) UpdateWireGuardPeer(ctx context.Context, p model.WireGuardPeer) error {
	return errors.New("not implemented")
}
func (s *fakeStore) DeleteWireGuardPeer(ctx context.Context, id int64) error {
	return errors.New("not implemented")
}
func (s *fakeStore) Close() error { return nil }

func (s *fakeStore) GetWANConfig(ctx context.Context) (model.WANConfig, error) {
	return model.WANConfig{}, errors.New("not implemented")
}

func (s *fakeStore) SaveWANConfig(ctx context.Context, cfg model.WANConfig) error {
	return errors.New("not implemented")
}

func (s *fakeStore) RecordMetricSample(ctx context.Context, sample model.MetricSample) error {
	return errors.New("not implemented")
}

func (s *fakeStore) ListMetricSamples(ctx context.Context, entityType string, entityID int64, since time.Time) ([]model.MetricSample, error) {
	return nil, errors.New("not implemented")
}

func (s *fakeStore) PruneMetricSamples(ctx context.Context, before time.Time) error {
	return errors.New("not implemented")
}

var _ store.Store = (*fakeStore)(nil)

func newTestManager(t *testing.T) (*Manager, *fakeExecutor, *fakeStore, *[]time.Time) {
	t.Helper()
	dir := t.TempDir()
	exec := &fakeExecutor{}
	store := newFakeStore()
	calls := &[]time.Time{}
	manager := NewManager(store, exec, dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	manager.SetClock(func() time.Time {
		if len(*calls) == 0 {
			return time.Unix(1700000000, 0)
		}
		return (*calls)[len(*calls)-1]
	})
	t.Cleanup(func() {
		if manager.timer != nil {
			manager.timer.Stop()
		}
	})
	return manager, exec, store, calls
}

func advanceClock(calls *[]time.Time, d time.Duration) {
	base := time.Unix(1700000000, 0)
	if len(*calls) > 0 {
		base = (*calls)[len(*calls)-1]
	}
	*calls = append(*calls, base.Add(d))
}

func TestSetModeLocalAppliesRuleset(t *testing.T) {
	manager, exec, _, _ := newTestManager(t)
	status, err := manager.SetMode(context.Background(), ModeLocal)
	if err != nil {
		t.Fatalf("set mode local: %v", err)
	}
	if status.Mode != ModeLocal {
		t.Fatalf("expected local mode, got %s", status.Mode)
	}
	applied, _, _ := exec.snapshot()
	if applied != 1 {
		t.Fatalf("expected 1 apply, got %d", applied)
	}
}

func TestVPNTransitionRollsBackWhenUnconfirmed(t *testing.T) {
	manager, exec, store, calls := newTestManager(t)
	ctx := context.Background()

	status, err := manager.SetMode(ctx, ModeVPN)
	if err != nil {
		t.Fatalf("set mode vpn: %v", err)
	}
	if !status.SecurePending {
		t.Fatal("vpn transition must start pending")
	}
	if status.PendingDeadline == nil {
		t.Fatal("pending deadline must be set")
	}

	// Still pending, not yet expired: reconcile must not revert.
	if err := manager.ReconcileOnce(ctx); err != nil {
		t.Fatalf("reconcile before deadline: %v", err)
	}
	if store.fw.SecurePending != true {
		t.Fatal("state must still be pending before deadline")
	}

	// Advance past the deadline: reconcile must roll back to local.
	advanceClock(calls, SecureConfirmWindow+time.Minute)
	if err := manager.ReconcileOnce(ctx); err != nil {
		t.Fatalf("reconcile after deadline: %v", err)
	}
	if store.fw.Mode != string(ModeLocal) {
		t.Fatalf("expected rollback to local, got %s", store.fw.Mode)
	}
	if store.fw.SecurePending {
		t.Fatal("pending must be cleared after rollback")
	}
	applied, _, _ := exec.snapshot()
	if applied < 2 {
		t.Fatalf("rollback must re-apply the local ruleset, applies=%d", applied)
	}
}

func TestStatusJSONUsesCamelCaseFields(t *testing.T) {
	data, err := json.Marshal(Status{
		Mode:              ModeLocal,
		SSHPort:           22,
		KnockConfigured:   true,
		PlatformSupported: true,
		AllowedNetworks:   []string{"172.16.128.0/24"},
		AllowedInterfaces: []string{"ens18"},
		NATInterface:      "ppp0",
	})
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	for _, key := range []string{
		"mode", "securePending", "pendingDeadline", "sshPort",
		"knockConfigured", "platformSupported", "allowedNetworks",
		"allowedInterfaces", "natInterface", "wireguardEnabled", "tailscaleTrusted",
	} {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("status JSON missing camelCase key %q: %s", key, data)
		}
	}
	if decoded["platformSupported"] != true || decoded["mode"] != "local" {
		t.Fatalf("unexpected status JSON values: %s", data)
	}
}

func TestRecoverOnBootReappliesPersistedRuleset(t *testing.T) {
	manager, exec, store, _ := newTestManager(t)
	ctx := context.Background()

	// A fresh install (no saved state) must not apply anything at boot.
	if err := manager.RecoverOnBoot(ctx); err != nil {
		t.Fatalf("recover fresh install: %v", err)
	}
	if applied, _, _ := exec.snapshot(); applied != 0 {
		t.Fatalf("fresh install must not apply ruleset, applied=%d", applied)
	}

	// Persisted local gateway state must be re-applied after a reboot.
	now := time.Now().UTC()
	configured := model.FirewallState{
		Mode:              "local",
		SSHPort:           22,
		AllowedNetworks:   []string{"172.16.128.0/24"},
		AllowedInterfaces: []string{"ens18", "tailscale0"},
		NATInterface:      "ppp0",
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := store.SaveFirewallState(ctx, configured); err != nil {
		t.Fatalf("save state: %v", err)
	}
	if err := manager.RecoverOnBoot(ctx); err != nil {
		t.Fatalf("recover configured state: %v", err)
	}
	applied, _, _ := exec.snapshot()
	if applied != 1 {
		t.Fatalf("configured firewall must re-apply once on boot, applied=%d", applied)
	}
	exec.mu.Lock()
	ruleset := exec.applied[0]
	exec.mu.Unlock()
	for _, expected := range []string{`iifname "ens18" accept`, "172.16.128.0/24", `oifname "ppp0" masquerade`} {
		if !strings.Contains(ruleset, expected) {
			t.Fatalf("restored ruleset missing %q:\n%s", expected, ruleset)
		}
	}
}

func TestConfirmSecureStopsRollback(t *testing.T) {
	manager, exec, store, calls := newTestManager(t)
	ctx := context.Background()

	if _, err := manager.SetMode(ctx, ModeVPN); err != nil {
		t.Fatalf("set mode vpn: %v", err)
	}
	status, err := manager.ConfirmSecure(ctx)
	if err != nil {
		t.Fatalf("confirm secure: %v", err)
	}
	if status.SecurePending || status.PendingDeadline != nil {
		t.Fatalf("confirm must clear pending state: %+v", status)
	}

	// Deadline passes but the transition was confirmed: no rollback.
	advanceClock(calls, SecureConfirmWindow+time.Minute)
	if err := manager.ReconcileOnce(ctx); err != nil {
		t.Fatalf("reconcile after confirm: %v", err)
	}
	if store.fw.Mode != string(ModeVPN) {
		t.Fatalf("confirmed vpn mode must survive reconcile, got %s", store.fw.Mode)
	}
	applied, _, _ := exec.snapshot()
	if applied != 1 {
		t.Fatalf("confirm must not re-apply rules, applies=%d", applied)
	}
}

func TestConfirmWithoutPendingFails(t *testing.T) {
	manager, _, _, _ := newTestManager(t)
	if _, err := manager.ConfirmSecure(context.Background()); err == nil {
		t.Fatal("confirm without pending transition must fail")
	}
}

func TestApplyFailureKeepsPreviousState(t *testing.T) {
	manager, exec, store, _ := newTestManager(t)
	exec.setApplyError(errors.New("nft: syntax error"))
	if _, err := manager.SetMode(context.Background(), ModeVPN); err == nil {
		t.Fatal("expected apply failure")
	}
	// Read through the store interface so sqlite-style defaults apply.
	state, err := store.GetFirewallState(context.Background())
	if err != nil {
		t.Fatalf("get state: %v", err)
	}
	if state.Mode != string(ModeLocal) {
		t.Fatalf("failed apply must keep local mode, got %s", state.Mode)
	}
	if state.SecurePending {
		t.Fatal("failed apply must not set pending")
	}
}

func TestCloseSSHAndPanic(t *testing.T) {
	manager, exec, store, _ := newTestManager(t)
	ctx := context.Background()

	if err := manager.CloseSSH(ctx); err != nil {
		t.Fatalf("close ssh: %v", err)
	}
	_, _, flushed := exec.snapshot()
	if flushed != 1 {
		t.Fatalf("expected 1 flush, got %d", flushed)
	}

	status, err := manager.Panic(ctx)
	if err != nil {
		t.Fatalf("panic: %v", err)
	}
	if status.Mode != ModeLocal {
		t.Fatalf("panic must reset mode to local, got %s", status.Mode)
	}
	applied, deleted, _ := exec.snapshot()
	if deleted != 1 {
		t.Fatalf("expected 1 delete, got %d", deleted)
	}
	if applied != 0 {
		t.Fatalf("panic must not re-apply rules, applies=%d", applied)
	}
	if store.fw.Mode != string(ModeLocal) {
		t.Fatalf("panic must persist local mode, got %s", store.fw.Mode)
	}
}

func TestSetAllowancesAppliesAndPersists(t *testing.T) {
	manager, exec, st, _ := newTestManager(t)
	ctx := context.Background()

	status, err := manager.SetAllowances(ctx, []string{"172.16.128.0/24"}, []string{"ens18", "tailscale0"}, "ppp0")
	if err != nil {
		t.Fatalf("set allowances: %v", err)
	}
	if len(status.AllowedNetworks) != 1 || status.NATInterface != "ppp0" {
		t.Fatalf("allowances not reflected in status: %+v", status)
	}
	persisted, err := st.GetFirewallState(ctx)
	if err != nil {
		t.Fatalf("get state: %v", err)
	}
	if len(persisted.AllowedInterfaces) != 2 || persisted.NATInterface != "ppp0" {
		t.Fatalf("allowances not persisted: %+v", persisted)
	}
	applied, _, _ := exec.snapshot()
	if applied != 1 {
		t.Fatalf("expected ruleset apply, got %d", applied)
	}
	// Bad allowances are rejected before touching the executor.
	appliedBefore := applied
	if _, err := manager.SetAllowances(ctx, []string{"garbage"}, nil, ""); err == nil {
		t.Fatal("expected validation error")
	}
	applied, _, _ = exec.snapshot()
	if applied != appliedBefore {
		t.Fatal("invalid allowances must not touch the executor")
	}
}

func TestWireGuardPortOnlyOpenedWhenEnabled(t *testing.T) {
	manager, exec, store, _ := newTestManager(t)
	ctx := context.Background()

	if _, err := manager.SetMode(ctx, ModeLocal); err != nil {
		t.Fatalf("set local with wireguard disabled: %v", err)
	}
	exec.mu.Lock()
	disabledRuleset := exec.applied[len(exec.applied)-1]
	exec.mu.Unlock()
	if strings.Contains(disabledRuleset, "udp dport 21820 accept") {
		t.Fatal("disabled WireGuard must not open its UDP port")
	}

	store.mu.Lock()
	store.wg.Enabled = true
	store.mu.Unlock()
	if _, err := manager.SetMode(ctx, ModeVPN); err != nil {
		t.Fatalf("set vpn with wireguard enabled: %v", err)
	}
	exec.mu.Lock()
	enabledRuleset := exec.applied[len(exec.applied)-1]
	exec.mu.Unlock()
	if !strings.Contains(enabledRuleset, "udp dport 21820 accept") {
		t.Fatal("enabled WireGuard must open its UDP port")
	}
	status, err := manager.Status(ctx)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if !status.WireGuardEnabled {
		t.Fatal("status must report WireGuard as enabled")
	}

	store.mu.Lock()
	store.wg.Enabled = false
	store.mu.Unlock()
	if _, err := manager.Refresh(ctx); err != nil {
		t.Fatalf("refresh after disabling wireguard: %v", err)
	}
	exec.mu.Lock()
	refreshed := exec.applied[len(exec.applied)-1]
	exec.mu.Unlock()
	if strings.Contains(refreshed, "udp dport 21820 accept") {
		t.Fatal("disabling WireGuard must remove its UDP allow rule on refresh")
	}
	if !strings.Contains(refreshed, "policy drop;") {
		t.Fatal("refresh must apply a complete persisted ruleset")
	}
}

func TestKnockPortsFileLifecycle(t *testing.T) {
	manager, exec, _, _ := newTestManager(t)
	dir := manager.dataDir
	ctx := context.Background()

	// First apply generates the knock ports file.
	if _, err := manager.SetMode(ctx, ModeVPN); err != nil {
		t.Fatalf("apply vpn: %v", err)
	}
	if applied, _, _ := exec.snapshot(); applied != 1 {
		t.Fatalf("expected 1 apply, got %d", applied)
	}
	ports, err := manager.KnockPortsForCLI()
	if err != nil {
		t.Fatalf("knock ports must exist after apply: %v", err)
	}
	path := filepath.Join(dir, "secrets", knockFileName)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("knock ports file must exist: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("knock ports file must be 0600, got %o", info.Mode().Perm())
	}
	for _, port := range ports {
		if port < MinKnockPort || port > MaxKnockPort {
			t.Fatalf("knock port %d outside band", port)
		}
	}
}
