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
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/brooqs/npm-go/internal/config"
	"github.com/brooqs/npm-go/internal/nginx"
	"github.com/brooqs/npm-go/internal/server"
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

	nginxManager := nginx.New(cfg.NginxBinary, cfg.NginxConfig, cfg.NginxInclude, cfg.ManageNginx)
	hosts, err := database.ListProxyHosts(ctx)
	if err != nil {
		return fmt.Errorf("list proxy hosts: %w", err)
	}
	if err := nginxManager.Apply(ctx, hosts); err != nil {
		logger.Warn("initial nginx configuration was not applied", "error", err)
	}

	appServer := server.New(server.Options{
		Store:        database,
		Nginx:        nginxManager,
		Logger:       logger,
		SessionTTL:   cfg.SessionTTL,
		SecureCookie: cfg.SecureCookie,
	})

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           appServer.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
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

func generatePassword() (string, error) {
	bytes := make([]byte, 18)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return strings.TrimRight(base64.RawURLEncoding.EncodeToString(bytes), "="), nil
}

func dataFile(dataDir, name string) string {
	return filepath.Join(dataDir, name)
}
