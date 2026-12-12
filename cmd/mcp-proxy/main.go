package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/anthropics/mcp-gateway/internal/config"
	"github.com/anthropics/mcp-gateway/internal/gateway"
	"github.com/anthropics/mcp-gateway/internal/logging"
)

func main() {
	configPath := flag.String("config", "config.yaml", "path to configuration file")
	tunnelDomain := flag.String("tunnel-domain", "", "tunnel base domain for prefix-keyed routes (overrides config)")
	flag.Parse()

	if err := run(*configPath, *tunnelDomain); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func warnUnknownKeys(configPath string, keys []string) {
	if len(keys) == 0 {
		return
	}
	slog.Warn("config file has keys that mcp-proxy does not read and ignores; check their spelling",
		"file", configPath,
		"unknown_keys", keys,
	)
}

func warnPathProblems(problems []string) {
	if len(problems) == 0 {
		return
	}
	slog.Warn("a file path in the config file has a problem; mcp-proxy still reads it, but would refuse to start if local_tunnel_client were true",
		"problems", problems,
	)
}

func warnNoNameCheck(cfg *config.Config) {
	if !cfg.LocalTunnelClient || cfg.TunnelDomain != "" {
		return
	}
	slog.Warn("no tunnel domain is set, so mcp-proxy does not check the server name of inner TLS connections and does not refuse a connection addressed to another tunnel's name; to turn the check on, set tunnel_domain in the config file (gateway.config.tunnel_domain in the Helm chart) or pass -tunnel-domain")
}

func run(configPath, tunnelDomain string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	if tunnelDomain != "" {
		cfg.TunnelDomain = strings.ToLower(tunnelDomain)
	}

	if err := logging.Setup(cfg.LogLevel); err != nil {
		return fmt.Errorf("setting up logging: %w", err)
	}

	warnUnknownKeys(configPath, cfg.UnknownKeys)
	warnPathProblems(cfg.PathProblems)
	warnNoNameCheck(cfg)

	slog.Info("loaded configuration",
		"route_count", len(cfg.Routes),
		"tunnel_domain", cfg.TunnelDomain,
		"sni_restricted_to_tunnel_domain", cfg.TunnelDomain != "",
	)

	for host, route := range cfg.Routes {
		scheme := "http"
		if route.UseTLS {
			scheme = "https"
		}
		slog.Info("route configured",
			"host", host,
			"upstream", scheme+"://"+route.Host+":"+route.Port,
		)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	gw, err := gateway.New(ctx, cfg)
	if err != nil {
		return fmt.Errorf("creating %s: %w", "mcp-proxy", err)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		slog.Info("mcp-proxy listening", "addr", cfg.ListenAddr)
		if err := gw.ListenAndServe(); err != nil {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return fmt.Errorf("server error: %w", err)
	case sig := <-sigCh:
		slog.Info("received signal, shutting down", "signal", sig.String())
		shutdownCtx, shutdownCancel := context.WithTimeout(ctx, time.Duration(cfg.ShutdownTimeout))
		defer shutdownCancel()

		if err := gw.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown error: %w", err)
		}
		slog.Info("mcp-proxy shut down successfully")
		return nil
	}
}
