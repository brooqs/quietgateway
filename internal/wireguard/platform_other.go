//go:build !linux

package wireguard

import "fmt"

// PlatformBackend reports that WireGuard management is unsupported on
// this platform. The server keeps the module disabled on non-Linux hosts.
func PlatformBackend() (Backend, error) {
	return nil, fmt.Errorf("wireguard management is only supported on linux")
}
