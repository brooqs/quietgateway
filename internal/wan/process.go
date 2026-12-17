package wan

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// isManagedPPPDCommand reports whether a pppd argv belongs to the managed
// quietgateway-wan peer.
func isManagedPPPDCommand(args []string) bool {
	if len(args) < 3 {
		return false
	}
	if filepath.Base(args[0]) != "pppd" {
		return false
	}
	for i := 1; i < len(args)-1; i++ {
		if args[i] == "call" && args[i+1] == PeerName {
			return true
		}
	}
	return false
}

// isPPPDProcess reports whether pid is a running pppd process.
func isPPPDProcess(pid int) bool {
	if pid < 2 {
		return false
	}
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil || len(data) == 0 {
		return false
	}
	args := strings.Split(strings.TrimRight(string(data), "\x00"), "\x00")
	return len(args) > 0 && filepath.Base(args[0]) == "pppd"
}

// managedPeerRunning scans /proc for a running pppd call quietgateway-wan.
// It returns false on platforms without procfs.
func managedPeerRunning() bool {
	matches, err := filepath.Glob("/proc/[0-9]*/cmdline")
	if err != nil {
		return false
	}
	for _, path := range matches {
		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 {
			continue
		}
		args := strings.Split(strings.TrimRight(string(data), "\x00"), "\x00")
		if isManagedPPPDCommand(args) {
			return true
		}
	}
	return false
}

// pppInterfacePID returns the pid recorded for a ppp interface, if any.
func pppInterfacePID(iface string) int {
	if iface == "" {
		return 0
	}
	for _, dir := range []string{"/run", "/var/run"} {
		data, err := os.ReadFile(filepath.Join(dir, iface+".pid"))
		if err != nil {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err == nil && pid > 1 {
			return pid
		}
	}
	return 0
}
