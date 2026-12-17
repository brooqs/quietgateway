package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/brooqs/quietgateway/internal/config"
	"github.com/brooqs/quietgateway/internal/firewall"
	"github.com/brooqs/quietgateway/internal/store/sqlite"
)

func splitCSV(value string) []string {
	out := make([]string, 0, 4)
	for _, field := range strings.Split(value, ",") {
		trimmed := strings.TrimSpace(field)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// runFirewall is the console-recovery entry point for the nftables
// firewall. It works even while the panel service is down: the reconciler
// inside the running service enforces persisted rollback deadlines.
func runFirewall(args []string) error {
	flags := flag.NewFlagSet("quietgateway firewall", flag.ContinueOnError)
	action := flags.String("action", "status", "status | bootstrap | secure | confirm | close-ssh | panic | knock-ports | allowances")
	dataDir := flags.String("data-dir", os.Getenv("QUIETGATEWAY_DATA_DIR"), "quietgateway persistent data directory")
	networks := flags.String("networks", "", "allowances: trusted networks, comma separated (e.g. 172.16.128.0/24,100.64.0.0/10)")
	interfaces := flags.String("interfaces", "", "allowances: trusted interfaces, comma separated (e.g. ens18,tailscale0)")
	natIface := flags.String("nat", "", "allowances: WAN interface for NAT masquerade (e.g. ppp0)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if runtime.GOOS != "linux" {
		return errors.New("firewall management is only supported on linux")
	}
	if *dataDir == "" {
		return errors.New("data directory is required (--data-dir or QUIETGATEWAY_DATA_DIR)")
	}

	cfg, err := config.Load([]string{"--data-dir", *dataDir})
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}

	database, err := sqlite.Open(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer database.Close()

	ctx := context.Background()
	if err := database.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate database: %w", err)
	}

	executor, err := firewall.NewNFTExecutor()
	if err != nil {
		return err
	}
	manager := firewall.NewManager(database, executor, cfg.DataDir, nil)

	switch strings.ToLower(strings.TrimSpace(*action)) {
	case "status":
		status, err := manager.Status(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("mode: %s\n", status.Mode)
		fmt.Printf("secure pending: %t\n", status.SecurePending)
		if status.PendingDeadline != nil {
			fmt.Printf("rollback deadline: %s\n", status.PendingDeadline.Format("2006-01-02 15:04:05 MST"))
		}
		fmt.Printf("ssh port: %d\n", status.SSHPort)
		fmt.Printf("knock configured: %t\n", status.KnockConfigured)
		fmt.Printf("platform supported: %t\n", status.PlatformSupported)
		return nil
	case "bootstrap":
		_, err = manager.SetMode(ctx, firewall.ModeLocal)
	case "secure":
		_, err = manager.SetMode(ctx, firewall.ModeVPN)
		if err == nil {
			fmt.Println("vpn rules applied; confirm from the panel within the rollback window or the firewall reverts automatically.")
		}
	case "confirm":
		_, err = manager.ConfirmSecure(ctx)
	case "close-ssh":
		err = manager.CloseSSH(ctx)
	case "allowances":
		sources := splitCSV(*networks)
		trusted := splitCSV(*interfaces)
		if len(sources) == 0 && len(trusted) == 0 && strings.TrimSpace(*natIface) == "" {
			return fmt.Errorf("allowances needs --networks and/or --interfaces and/or --nat")
		}
		_, err = manager.SetAllowances(ctx, sources, trusted, strings.TrimSpace(*natIface))
	case "panic":
		_, err = manager.Panic(ctx)
		if err == nil {
			fmt.Println("managed table deleted; the host firewall is no longer managed by quietgateway.")
		}
	case "knock-ports":
		ports, portsErr := manager.KnockPortsForCLI()
		if portsErr != nil {
			return portsErr
		}
		fmt.Printf("knock sequence (UDP): %d -> %d -> %d\n", ports[0], ports[1], ports[2])
		fmt.Println("send the sequence from your client, then connect via SSH within the allow window.")
		return nil
	default:
		return fmt.Errorf("unknown firewall action %q (use status, bootstrap, secure, confirm, close-ssh, panic, knock-ports)", *action)
	}
	if err != nil {
		return err
	}
	status, statusErr := manager.Status(ctx)
	if statusErr != nil {
		return statusErr
	}
	fmt.Printf("mode: %s | secure pending: %t\n", status.Mode, status.SecurePending)
	return nil
}
