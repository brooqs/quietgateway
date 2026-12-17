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
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/brooqs/quietgateway/internal/nginx"
	"github.com/brooqs/quietgateway/internal/node"
)

type nodeConfig struct {
	ListenAddr        string
	DataDir           string
	NginxBinary       string
	NginxConfig       string
	NginxInclude      string
	NginxCABundle     string
	VerifyUpstreamTLS bool
	TokenFile         string
}

func runNode(args []string) error {
	cfg := nodeConfig{
		ListenAddr:        envOr("QUIETGATEWAY_NODE_LISTEN", "127.0.0.1:8444"),
		DataDir:           envOr("QUIETGATEWAY_NODE_DATA_DIR", "/var/lib/quietgateway-node"),
		NginxBinary:       envOr("QUIETGATEWAY_NGINX_BINARY", "nginx"),
		NginxConfig:       envOr("QUIETGATEWAY_NGINX_CONFIG", "/etc/nginx/nginx.conf"),
		NginxInclude:      envOr("QUIETGATEWAY_NGINX_INCLUDE_DIR", "/etc/nginx/conf.d"),
		NginxCABundle:     envOr("QUIETGATEWAY_NGINX_CA_BUNDLE", defaultNodeCABundle()),
		VerifyUpstreamTLS: true,
		TokenFile:         os.Getenv("QUIETGATEWAY_NODE_TOKEN_FILE"),
	}
	if raw := os.Getenv("QUIETGATEWAY_NGINX_VERIFY_UPSTREAM_TLS"); raw != "" {
		parsed, err := parseEnvBool(raw)
		if err != nil {
			return fmt.Errorf("QUIETGATEWAY_NGINX_VERIFY_UPSTREAM_TLS: %w", err)
		}
		cfg.VerifyUpstreamTLS = parsed
	}
	fs := flag.NewFlagSet("quietgateway node", flag.ContinueOnError)
	fs.StringVar(&cfg.ListenAddr, "listen", cfg.ListenAddr, "node API listen address (use the tailnet address)")
	fs.StringVar(&cfg.DataDir, "data-dir", cfg.DataDir, "node data directory for certificates and access lists")
	fs.StringVar(&cfg.NginxBinary, "nginx-binary", cfg.NginxBinary, "path to the nginx executable")
	fs.StringVar(&cfg.NginxConfig, "nginx-config", cfg.NginxConfig, "path to the main nginx configuration")
	fs.StringVar(&cfg.NginxInclude, "nginx-include-dir", cfg.NginxInclude, "directory where the generated quietgateway.conf is written")
	fs.StringVar(&cfg.NginxCABundle, "nginx-ca-bundle", cfg.NginxCABundle, "CA bundle used to verify HTTPS upstreams")
	fs.BoolVar(&cfg.VerifyUpstreamTLS, "nginx-verify-upstream-tls", cfg.VerifyUpstreamTLS, "verify HTTPS upstream certificates")
	fs.StringVar(&cfg.TokenFile, "token-file", cfg.TokenFile, "file containing the node bearer token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument: %s", fs.Arg(0))
	}
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		return errors.New("listen address cannot be empty")
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		return errors.New("data directory cannot be empty")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return fmt.Errorf("create node data directory: %w", err)
	}
	dataDir, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		return err
	}
	cfg.DataDir = dataDir

	token, tokenPath, err := resolveNodeToken(cfg)
	if err != nil {
		return err
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)
	if tokenPath != "" {
		logger.Info("node token loaded", "path", tokenPath)
	}

	nginxManager := nginx.New(cfg.NginxBinary, cfg.NginxConfig, cfg.NginxInclude, true, nginx.Options{
		CABundle:          cfg.NginxCABundle,
		VerifyUpstreamTLS: cfg.VerifyUpstreamTLS,
	})
	agent := node.NewAgent(version, cfg.DataDir, token, nginxManager, logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           agent.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	serverErrors := make(chan error, 1)
	go func() {
		logger.Info("quietgateway node started",
			"version", version,
			"address", cfg.ListenAddr,
			"data_dir", cfg.DataDir,
			"nginx_include_dir", cfg.NginxInclude,
		)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErrors <- err
		}
		close(serverErrors)
	}()
	select {
	case <-ctx.Done():
		logger.Info("node shutdown requested")
	case err := <-serverErrors:
		if err != nil {
			return fmt.Errorf("serve node HTTP: %w", err)
		}
		return nil
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown node HTTP: %w", err)
	}
	return nil
}

func resolveNodeToken(cfg nodeConfig) (string, string, error) {
	if raw := strings.TrimSpace(os.Getenv("QUIETGATEWAY_NODE_TOKEN")); raw != "" {
		return raw, "", nil
	}
	path := cfg.TokenFile
	if path == "" {
		path = filepath.Join(cfg.DataDir, "secrets", "node-token")
	}
	data, err := os.ReadFile(path)
	if err == nil {
		token := strings.TrimSpace(string(data))
		if token == "" {
			return "", "", fmt.Errorf("node token file %s is empty", path)
		}
		return token, path, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", "", fmt.Errorf("read node token: %w", err)
	}
	if cfg.TokenFile != "" {
		return "", "", fmt.Errorf("node token file %s does not exist", path)
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate node token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", "", fmt.Errorf("create node secrets directory: %w", err)
	}
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		return "", "", fmt.Errorf("write node token: %w", err)
	}
	return token, path, nil
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func parseEnvBool(value string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	}
	return false, fmt.Errorf("invalid boolean %q", value)
}

func defaultNodeCABundle() string {
	if runtime.GOOS == "darwin" {
		return "/etc/ssl/cert.pem"
	}
	if runtime.GOOS == "windows" {
		return ""
	}
	return "/etc/ssl/certs/ca-certificates.crt"
}
