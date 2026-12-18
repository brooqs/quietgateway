//go:build !linux

package hostinfo

import (
	"os"
	"runtime"
)

// Snapshot returns basic host information on non-Linux platforms.
func Snapshot() Metrics {
	m := Metrics{Arch: runtime.GOARCH, CPUCount: runtime.NumCPU()}
	if hostname, err := os.Hostname(); err == nil {
		m.Hostname = hostname
	}
	m.OS = runtime.GOOS
	return m
}
