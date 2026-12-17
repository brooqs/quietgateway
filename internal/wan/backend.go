package wan

import (
	"context"
	"sync"

	"github.com/brooqs/quietgateway/internal/model"
)

// FakeBackend records calls and serves canned state for tests.
type FakeBackend struct {
	mu           sync.Mutex
	applied      int
	ups          int
	downs        int
	lastConfig   *model.WANConfig
	lastPass     string
	state        State
	availableErr error
	upErr        error
}

// NewFakeBackend returns an in-memory WAN backend.
func NewFakeBackend() *FakeBackend { return &FakeBackend{} }

func (f *FakeBackend) SetAvailable(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.availableErr = err
}

func (f *FakeBackend) SetUpError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.upErr = err
}

func (f *FakeBackend) SetState(state State) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state = state
}

func (f *FakeBackend) Available() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.availableErr
}

func (f *FakeBackend) Apply(cfg model.WANConfig, password string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied++
	cfgCopy := cfg
	f.lastConfig = &cfgCopy
	f.lastPass = password
	return nil
}

func (f *FakeBackend) Up(ctx context.Context, cfg model.WANConfig, password string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.upErr != nil {
		return f.upErr
	}
	f.ups++
	return nil
}

func (f *FakeBackend) Down(ctx context.Context, cfg model.WANConfig) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.downs++
	return nil
}

func (f *FakeBackend) State(ctx context.Context, cfg model.WANConfig) (State, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state, nil
}

// Interfaces lists candidate ethernet interfaces for the WAN form.
func (f *FakeBackend) Interfaces() ([]InterfaceInfo, error) {
	return []InterfaceInfo{
		{Name: "ens18", Up: true, Addresses: []string{"172.16.128.1/24"}},
		{Name: "ens19", Up: true},
	}, nil
}

// Snapshot exposes recorded calls for assertions.
func (f *FakeBackend) Snapshot() (applied, ups, downs int, lastPass string, lastCfg *model.WANConfig) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.applied, f.ups, f.downs, f.lastPass, f.lastConfig
}

var _ Backend = (*FakeBackend)(nil)
