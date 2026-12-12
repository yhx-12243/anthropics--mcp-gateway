package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/anthropics/mcp-gateway/internal/setup"
)

// version is set at build time via -ldflags "-X main.version=<commit>".
// In binaries/20261109-{amd,arm}/setup this value is "57f302d3f60d".
var version = "dev"

const usage = `Usage: setup <subcommand> [flags]

Subcommands:
  init         Attach to tunnel, generate certs, and write outputs
  renew-cert   Issue a new server certificate signed by the CA
  version      Print build commit

Run 'setup <subcommand> --help' for subcommand-specific flags.
`

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})))

	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage)
		os.Exit(1)
	}

	switch os.Args[1] {
	case "init":
		if err := runInit(os.Args[2:]); err != nil {
			slog.Error("init failed", "error", err)
			os.Exit(1)
		}
	case "renew-cert":
		if err := runRenewCert(os.Args[2:]); err != nil {
			slog.Error("renew-cert failed", "error", err)
			os.Exit(1)
		}
	case "version", "--version":
		fmt.Printf("setup %s\n", version)
	case "-h", "--help", "help":
		fmt.Fprintf(os.Stderr, usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n\n", os.Args[1])
		fmt.Fprintf(os.Stderr, usage)
		os.Exit(1)
	}
}

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	apiURL := fs.String("api-url", "", "Anthropic API base URL (or API_URL env var)")
	outputSpec := fs.String("output", "", "Output location: dir:/path or k8s-secret:NAME")
	certDuration := fs.Duration("cert-duration", 90*24*time.Hour, "Server certificate validity duration")
	tokenVersion := fs.String("token-version", "", "Change-detection string; if it differs from stored token-version the tunnel token is rotated")
	transport := fs.String("transport", "", `Tunnel transport this deployment runs, "cloudflare" (default; mcp-tunnel chart 2.x) or "relay" (chart 3.x) (or TUNNEL_TRANSPORT env var); checked against the transport the API reports for the tunnel, and a relay tunnel's token is taken from create/rotate_token instead of reveal_token`)
	displayName := fs.String("display-name", "", "Name shown in the Console and claude.ai for a tunnel this run creates; ignored when attaching to an existing tunnel")
	registerAuthFlags(fs)

	if err := fs.Parse(args); err != nil {
		return err
	}

	resolvedAPIURL := *apiURL
	if resolvedAPIURL == "" {
		resolvedAPIURL = os.Getenv("API_URL")
	}

	auth, tunnelID, err := resolveInitParams()
	if err != nil {
		return err
	}

	out, err := setup.ParseOutput(*outputSpec, "mcp-tunnel")
	if err != nil {
		return err
	}

	resolvedTransport := *transport
	if resolvedTransport == "" {
		resolvedTransport = os.Getenv("TUNNEL_TRANSPORT")
	}

	return setup.RunInit(setup.InitConfig{
		APIURL:       resolvedAPIURL,
		Auth:         auth,
		TunnelID:     tunnelID,
		Output:       out,
		CertDuration: *certDuration,
		TokenVersion: *tokenVersion,
		Transport:    resolvedTransport,
		DisplayName:  *displayName,
	})
}

func runRenewCert(args []string) error {
	fs := flag.NewFlagSet("renew-cert", flag.ExitOnError)
	outputSpec := fs.String("output", "", "Output location: dir:/path or k8s-secret:NAME")
	certDuration := fs.Duration("cert-duration", 90*24*time.Hour, "Server certificate validity duration")
	renewBefore := fs.Duration("renew-before", 0, "Skip renewal if the existing cert has more than this long until expiry (0 = always renew)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	out, err := setup.ParseOutput(*outputSpec, "mcp-tunnel")
	if err != nil {
		return err
	}

	return setup.RunRenew(setup.RenewConfig{
		Output:       out,
		CertDuration: *certDuration,
		RenewBefore:  *renewBefore,
	})
}
