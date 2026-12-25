package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/brooqs/quietgateway/internal/certificate"
	"github.com/brooqs/quietgateway/internal/config"
	"github.com/brooqs/quietgateway/internal/firewall"
	"github.com/brooqs/quietgateway/internal/headscale"
	"github.com/brooqs/quietgateway/internal/mesh"
	"github.com/brooqs/quietgateway/internal/model"
	"github.com/brooqs/quietgateway/internal/nginx"
	"github.com/brooqs/quietgateway/internal/nodehub"
	"github.com/brooqs/quietgateway/internal/npmimport"
	"github.com/brooqs/quietgateway/internal/password"
	"github.com/brooqs/quietgateway/internal/server"
	"github.com/brooqs/quietgateway/internal/settings"
	"github.com/brooqs/quietgateway/internal/store"
	"github.com/brooqs/quietgateway/internal/store/sqlite"
	"github.com/brooqs/quietgateway/internal/wan"
	"github.com/brooqs/quietgateway/internal/wireguard"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintf(os.Stderr, "quietgateway: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) > 1 && os.Args[1] == "reset-password" {
		return runResetPassword(os.Args[2:])
	}
	if len(os.Args) > 1 && os.Args[1] == "import-npm" {
		return runImportNPM(os.Args[2:])
	}
	if len(os.Args) > 1 && os.Args[1] == "firewall" {
		return runFirewall(os.Args[2:])
	}
	if len(os.Args) > 1 && os.Args[1] == "knock" {
		return runKnock(os.Args[2:])
	}
	if len(os.Args) > 1 && os.Args[1] == "node" {
		return runNode(os.Args[2:])
	}
	cfg, err := config.Load(os.Args[1:])
	if err != nil {
		return err
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	database, err := sqlite.Open(cfg.DataDir)
	if err != nil {
		return err
	}
	defer database.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := database.Migrate(ctx); err != nil {
		return err
	}

	initialPassword := cfg.AdminPassword
	generatedPassword := false
	if initialPassword == "" {
		initialPassword, err = generatePassword()
		if err != nil {
			return fmt.Errorf("generate initial administrator password: %w", err)
		}
		generatedPassword = true
	}

	created, err := database.BootstrapAdmin(ctx, cfg.AdminEmail, initialPassword, "Administrator")
	if err != nil {
		return err
	}
	if created {
		logger.Info("initial administrator created", "email", cfg.AdminEmail)
		if generatedPassword {
			fmt.Printf("Initial administrator password: %s\n", initialPassword)
			fmt.Println("Change this password before exposing the service.")
		}
	} else if _, lookupErr := database.UserByEmail(ctx, cfg.AdminEmail); lookupErr != nil {
		// Bootstrap skipped because the configured e-mail does not match an
		// existing administrator, yet other administrators own this
		// instance. Nothing was created or modified; surface the mismatch
		// instead of silently creating a second account.
		logger.Warn("bootstrap skipped: configured admin e-mail does not exist but administrators are present; no account was created or modified", "email", cfg.AdminEmail)
	}

	nginxManager := nginx.New(cfg.NginxBinary, cfg.NginxConfig, cfg.NginxInclude, cfg.ManageNginx, nginx.Options{
		CABundle:          cfg.NginxCABundle,
		VerifyUpstreamTLS: cfg.VerifyUpstreamTLS,
	})
	hosts, err := database.ListProxyHosts(ctx)
	if err != nil {
		return fmt.Errorf("list proxy hosts: %w", err)
	}
	localHosts := make([]model.ProxyHost, 0, len(hosts))
	for _, host := range hosts {
		if host.NodeID == 0 {
			localHosts = append(localHosts, host)
		}
	}
	if err := nginxManager.Apply(ctx, localHosts); err != nil {
		logger.Warn("initial nginx configuration was not applied", "error", err)
	}

	settingsDefaults := settings.Defaults{
		ACMEEmail:          cfg.AdminEmail,
		ACMEStaging:        cfg.ACMEStaging,
		ACMEDNSResolvers:   cfg.ACMEDNSResolvers,
		CloudflareAPIToken: cfg.CloudflareAPIToken,
	}
	loadedSettings, err := settings.Load(ctx, database, cfg.DataDir, settingsDefaults)
	if err != nil {
		return fmt.Errorf("load application settings: %w", err)
	}
	certificateIssuer := certificate.NewLegoIssuer(
		cfg.DataDir,
		loadedSettings.CloudflareToken,
		loadedSettings.ACMEStaging,
		loadedSettings.ACMEDNSResolvers,
	)

	// WireGuard is Linux-only at runtime; other platforms keep the section
	// disabled and the API answers with a clear "unavailable" error.
	var wireGuardService *wireguard.Service
	if runtime.GOOS == "linux" {
		backend, backendErr := wireguard.PlatformBackend()
		if backendErr != nil {
			logger.Warn("wireguard backend unavailable", "error", backendErr)
		} else {
			wireGuardService = wireguard.NewService(database, backend, cfg.DataDir, logger)
		}
	}
	if wireGuardService != nil {
		go wireGuardService.RestoreOnBoot(ctx)
	}

	// The nftables firewall manager is also Linux-only. The reconciler
	// enforces pending rollback deadlines even after restarts.
	var firewallManager *firewall.Manager
	if runtime.GOOS == "linux" {
		executor, executorErr := firewall.NewNFTExecutor()
		if executorErr != nil {
			logger.Warn("nftables firewall unavailable", "error", executorErr)
		} else {
			firewallManager = firewall.NewManager(database, executor, cfg.DataDir, logger)
			firewallManager.Start(ctx)
			if err := firewallManager.RecoverOnBoot(ctx); err != nil {
				logger.Warn("firewall boot recovery", "error", err)
			}
		}
	}

	// PPPoE WAN management is Linux-only and requires pppd.
	var wanService *wan.Service
	if runtime.GOOS == "linux" {
		wanBackend, wanErr := wan.NewLinuxBackend()
		if wanErr != nil {
			logger.Warn("wan management unavailable", "error", wanErr)
		} else {
			wanService = wan.NewService(database, wanBackend, cfg.DataDir, logger)
		}
	}
	if wanService != nil {
		go wanService.AutoConnect(ctx)
	}

	headscaleService := headscale.NewService(database, cfg.DataDir, logger)
	meshService := mesh.NewService()
	nodeHubService := nodehub.NewService(database, cfg.DataDir, logger)

	appServer := server.New(server.Options{
		Store:             database,
		Nginx:             nginxManager,
		Logger:            logger,
		SessionTTL:        cfg.SessionTTL,
		SecureCookie:      cfg.SecureCookie,
		TrustedProxies:    cfg.TrustedProxies,
		DataDir:           cfg.DataDir,
		CertificateIssuer: certificateIssuer,
		Settings:          loadedSettings,
		SettingsDefaults:  settingsDefaults,
		Version:           version,
		WireGuard:         wireGuardService,
		Firewall:          firewallManager,
		WAN:               wanService,
		Headscale:         headscaleService,
		Mesh:              meshService,
		NodeHub:           nodeHubService,
		ListenAddr:        cfg.ListenAddr,
	})
	appServer.StartDashboardCollector(ctx)
	startCertificateRenewal(ctx, appServer, logger)

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           appServer.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      10 * time.Minute,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	serverErrors := make(chan error, 1)
	go func() {
		logger.Info("quietgateway started",
			"version", version,
			"address", cfg.ListenAddr,
			"data_dir", cfg.DataDir,
			"manage_nginx", cfg.ManageNginx,
		)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErrors <- err
		}
		close(serverErrors)
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutdown requested")
	case err := <-serverErrors:
		if err != nil {
			return fmt.Errorf("serve HTTP: %w", err)
		}
		return nil
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown HTTP server: %w", err)
	}
	logger.Info("quietgateway stopped")
	return nil
}

func startCertificateRenewal(ctx context.Context, appServer *server.Server, logger *slog.Logger) {
	go func() {
		renew := func() {
			if err := appServer.RenewCertificates(ctx); err != nil && ctx.Err() == nil {
				logger.Error("renew certificates", "error", err)
			}
		}
		renew()
		ticker := time.NewTicker(12 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				renew()
			}
		}
	}()
}

func runImportNPM(args []string) error {
	defaultDataDirectory, err := config.DefaultDataDir()
	if err != nil {
		return err
	}
	dataDirectoryDefault := os.Getenv("QUIETGATEWAY_DATA_DIR")
	if dataDirectoryDefault == "" {
		dataDirectoryDefault = defaultDataDirectory
	}
	emailDefault := os.Getenv("QUIETGATEWAY_ADMIN_EMAIL")
	if emailDefault == "" {
		emailDefault = "admin@example.com"
	}

	flags := flag.NewFlagSet("quietgateway import-npm", flag.ContinueOnError)
	sourcePath := flags.String("source", "", "path to Nginx Proxy Manager database.sqlite (read-only)")
	dataDirectory := flags.String("data-dir", dataDirectoryDefault, "quietgateway persistent data directory")
	email := flags.String("email", emailDefault, "fallback ACME email for imported certificates")
	letsEncryptDir := flags.String("letsencrypt-dir", "", "optional Nginx Proxy Manager /etc/letsencrypt or /etc/letsencrypt/live directory for importing Let's Encrypt files")
	dryRun := flags.Bool("dry-run", false, "validate and report without writing changes")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected argument: %s", flags.Arg(0))
	}
	*sourcePath = strings.TrimSpace(*sourcePath)
	*dataDirectory = strings.TrimSpace(*dataDirectory)
	*email = strings.TrimSpace(*email)
	*letsEncryptDir = strings.TrimSpace(*letsEncryptDir)
	if *sourcePath == "" {
		return errors.New("--source is required (path to Nginx Proxy Manager database.sqlite)")
	}
	if *dataDirectory == "" {
		return errors.New("data directory cannot be empty")
	}
	sourceInfo, err := os.Stat(*sourcePath)
	if err != nil {
		return fmt.Errorf("source database is not accessible: %w", err)
	}
	if !sourceInfo.Mode().IsRegular() {
		return errors.New("source database must be a regular file")
	}

	ctx := context.Background()
	database, err := sqlite.Open(*dataDirectory)
	if err != nil {
		return err
	}
	defer database.Close()
	if err := database.Migrate(ctx); err != nil {
		return err
	}
	report, err := npmimport.Run(ctx, database, npmimport.Options{
		SourcePath:     *sourcePath,
		DataDir:        *dataDirectory,
		DefaultEmail:   *email,
		LetsEncryptDir: *letsEncryptDir,
		DryRun:         *dryRun,
	})
	if err != nil {
		return err
	}
	if report.DryRun {
		fmt.Println("Dry run: no changes were written.")
	}
	fmt.Printf("Certificates: scanned=%d imported=%d pending-renewal=%d skipped=%d\n",
		report.CertificatesScanned, report.CertificatesImported, report.CertificatesPending, report.CertificatesSkipped)
	fmt.Printf("Proxy hosts: scanned=%d imported=%d skipped=%d\n",
		report.HostsScanned, report.HostsImported, report.HostsSkipped)
	for _, warning := range report.Warnings {
		fmt.Printf("warning: %s\n", warning)
	}
	if !report.DryRun {
		fmt.Println("Import complete. Restart quietgateway to apply the imported Nginx configuration.")
	}
	return nil
}

func runResetPassword(args []string) error {
	defaultDataDirectory, err := config.DefaultDataDir()
	if err != nil {
		return err
	}
	dataDirectoryDefault := os.Getenv("QUIETGATEWAY_DATA_DIR")
	if dataDirectoryDefault == "" {
		dataDirectoryDefault = defaultDataDirectory
	}
	emailDefault := os.Getenv("QUIETGATEWAY_ADMIN_EMAIL")
	if emailDefault == "" {
		emailDefault = "admin@example.com"
	}

	flags := flag.NewFlagSet("quietgateway reset-password", flag.ContinueOnError)
	dataDirectory := flags.String("data-dir", dataDirectoryDefault, "persistent data directory")
	email := flags.String("email", emailDefault, "administrator email")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected argument: %s", flags.Arg(0))
	}
	*dataDirectory = strings.TrimSpace(*dataDirectory)
	*email = strings.ToLower(strings.TrimSpace(*email))
	if *dataDirectory == "" {
		return errors.New("data directory cannot be empty")
	}
	if *email == "" {
		return errors.New("administrator email cannot be empty")
	}

	passwordValue := os.Getenv("QUIETGATEWAY_ADMIN_PASSWORD")
	generated := false
	if passwordValue == "" {
		passwordValue, err = generatePassword()
		if err != nil {
			return fmt.Errorf("generate reset password: %w", err)
		}
		generated = true
	}
	if err := password.Validate(passwordValue); err != nil {
		return err
	}
	hash, err := password.Hash(passwordValue)
	if err != nil {
		return fmt.Errorf("hash reset password: %w", err)
	}

	database, err := sqlite.Open(*dataDirectory)
	if err != nil {
		return err
	}
	defer database.Close()
	ctx := context.Background()
	if err := database.Migrate(ctx); err != nil {
		return err
	}
	if err := database.ResetPassword(ctx, *email, hash); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("administrator %q was not found", *email)
		}
		return err
	}

	fmt.Printf("Password reset completed for %s. All sessions were revoked.\n", *email)
	if generated {
		fmt.Printf("New temporary password: %s\n", passwordValue)
		fmt.Println("The temporary password must be changed after the next login.")
	}
	return nil
}

func generatePassword() (string, error) {
	bytes := make([]byte, 18)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return strings.TrimRight(base64.RawURLEncoding.EncodeToString(bytes), "="), nil
}
