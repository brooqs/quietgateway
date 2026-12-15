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
	"strings"
	"syscall"
	"time"

	"github.com/brooqs/npm-go/internal/certificate"
	"github.com/brooqs/npm-go/internal/config"
	"github.com/brooqs/npm-go/internal/nginx"
	"github.com/brooqs/npm-go/internal/password"
	"github.com/brooqs/npm-go/internal/server"
	"github.com/brooqs/npm-go/internal/store"
	"github.com/brooqs/npm-go/internal/store/sqlite"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintf(os.Stderr, "npm-go: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) > 1 && os.Args[1] == "reset-password" {
		return runResetPassword(os.Args[2:])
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
	}

	nginxManager := nginx.New(cfg.NginxBinary, cfg.NginxConfig, cfg.NginxInclude, cfg.ManageNginx, nginx.Options{
		CABundle:          cfg.NginxCABundle,
		VerifyUpstreamTLS: cfg.VerifyUpstreamTLS,
	})
	hosts, err := database.ListProxyHosts(ctx)
	if err != nil {
		return fmt.Errorf("list proxy hosts: %w", err)
	}
	if err := nginxManager.Apply(ctx, hosts); err != nil {
		logger.Warn("initial nginx configuration was not applied", "error", err)
	}

	var certificateIssuer certificate.Issuer
	if cfg.CloudflareAPIToken != "" {
		certificateIssuer = certificate.NewLegoIssuer(cfg.DataDir, cfg.CloudflareAPIToken, cfg.ACMEStaging, cfg.ACMEDNSResolvers)
	}
	appServer := server.New(server.Options{
		Store:             database,
		Nginx:             nginxManager,
		Logger:            logger,
		SessionTTL:        cfg.SessionTTL,
		SecureCookie:      cfg.SecureCookie,
		TrustedProxies:    cfg.TrustedProxies,
		DataDir:           cfg.DataDir,
		CertificateIssuer: certificateIssuer,
	})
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
		logger.Info("npm-go started",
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
	logger.Info("npm-go stopped")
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

func runResetPassword(args []string) error {
	defaultDataDirectory, err := config.DefaultDataDir()
	if err != nil {
		return err
	}
	dataDirectoryDefault := os.Getenv("NPM_GO_DATA_DIR")
	if dataDirectoryDefault == "" {
		dataDirectoryDefault = defaultDataDirectory
	}
	emailDefault := os.Getenv("NPM_GO_ADMIN_EMAIL")
	if emailDefault == "" {
		emailDefault = "admin@example.com"
	}

	flags := flag.NewFlagSet("npm-go reset-password", flag.ContinueOnError)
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

	passwordValue := os.Getenv("NPM_GO_ADMIN_PASSWORD")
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
