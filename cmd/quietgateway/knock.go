package main

import (
	"flag"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// runKnock sends the sequential UDP knock packets toward the WireGuard
// server from any machine that has the quietgateway binary. Ports come
// from the server-side `quietgateway firewall -action knock-ports`.
func runKnock(args []string) error {
	flags := flag.NewFlagSet("quietgateway knock", flag.ContinueOnError)
	host := flags.String("host", "", "WireGuard server host name or IP (required)")
	ports := flags.String("ports", "", "knock sequence as comma-separated UDP ports, e.g. 21001,21002,21003 (required)")
	delay := flags.Duration("wait", 300*time.Millisecond, "pause between knock packets")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*host) == "" {
		return fmt.Errorf("--host is required")
	}
	if strings.TrimSpace(*ports) == "" {
		return fmt.Errorf("--ports is required (see `quietgateway firewall -action knock-ports` on the server)")
	}

	sequence := make([]int, 0, 3)
	for _, field := range strings.Split(*ports, ",") {
		port, parseErr := strconv.Atoi(strings.TrimSpace(field))
		if parseErr != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid port %q", field)
		}
		sequence = append(sequence, port)
	}
	if len(sequence) < 2 {
		return fmt.Errorf("at least two ports are required")
	}

	fmt.Printf("knocking %s:", *host)
	for _, port := range sequence {
		address := net.JoinHostPort(*host, strconv.Itoa(port))
		connection, dialErr := net.DialTimeout("udp", address, 2*time.Second)
		if dialErr != nil {
			return fmt.Errorf("send knock to %s: %w", address, dialErr)
		}
		// A single marker byte is enough; the firewall counts the packet,
		// not its payload.
		if _, writeErr := connection.Write([]byte("q")); writeErr != nil {
			connection.Close()
			return fmt.Errorf("send knock to %s: %w", address, writeErr)
		}
		connection.Close()
		fmt.Printf(" %d", port)
		time.Sleep(*delay)
	}
	fmt.Printf("\nSequence sent. Open SSH now; the window typically stays open for an hour.\n")
	fmt.Printf("One-liner alternative: for p in %s; do nc -u -w1 %s \"$p\"; sleep 0.3; done\n", *ports, *host)
	return nil
}
