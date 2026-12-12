package setup

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	anthropic "github.com/anthropics/anthropic-sdk-go"
)

const (
	TransportCloudflare = "cloudflare"
	TransportRelay      = "relay"
)

// InitConfig configures RunInit.
type InitConfig struct {
	APIURL       string
	Auth         AuthConfig
	TunnelID     string
	Output       Output
	CertDuration time.Duration
	TokenVersion string
	Transport    string
	DisplayName  string
}

// RunInit initializes or reconciles a tunnel, its CA/server certificates, and its connector token.
func RunInit(cfg InitConfig) error {
	transport := cfg.Transport
	if transport == "" {
		transport = TransportCloudflare
	}
	if transport != TransportCloudflare && transport != TransportRelay {
		return fmt.Errorf("--transport must be %q or %q, got %q", TransportCloudflare, TransportRelay, transport)
	}

	client, err := NewSDKClient(cfg.Auth, cfg.APIURL)
	if err != nil {
		return fmt.Errorf("building API client: %w", err)
	}

	existingID, err := cfg.Output.Read("tunnel-id")
	if err != nil {
		return fmt.Errorf("checking existing tunnel ID: %w", err)
	}

	ctx := context.Background()
	targetID := existingID
	if cfg.TunnelID != "" {
		targetID = cfg.TunnelID
	}

	tunnel, err := obtainTunnel(ctx, client, targetID, existingID, cfg)
	if err != nil {
		return err
	}

	if tunnel.changed {
		checkpoint := map[string]string{
			"tunnel-id":     tunnel.id,
			"tunnel-domain": tunnel.domain,
		}
		if transport == TransportRelay {
			checkpoint["relay-token"] = tunnel.issuedToken
			checkpoint["relay-token-tunnel-id"] = ""
			if tunnel.issuedToken != "" {
				checkpoint["relay-token-tunnel-id"] = tunnel.id
			}
		}
		if err := cfg.Output.Write(checkpoint); err != nil {
			return fmt.Errorf("checkpointing tunnel ID: %w", err)
		}
	}

	if err := checkTransport(tunnel, transport); err != nil {
		return err
	}

	caCert, err := cfg.Output.Read("ca.crt")
	if err != nil {
		return fmt.Errorf("reading existing CA cert: %w", err)
	}
	caKey, err := cfg.Output.Read("ca.key")
	if err != nil {
		return fmt.Errorf("reading existing CA key: %w", err)
	}

	var caGenerated bool
	if caCert != "" && caKey != "" {
		slog.Info("using existing CA certificate from output")
	} else {
		slog.Info("generating self-signed CA certificate")
		caCertBytes, caKeyBytes, err := GenerateCA()
		if err != nil {
			return fmt.Errorf("generating CA: %w", err)
		}
		caCert = string(caCertBytes)
		caKey = string(caKeyBytes)
		caGenerated = true
		slog.Info("CA certificate generated")
	}

	if tunnel.changed || caGenerated {
		slog.Info("registering CA certificate with API")
		_, err := client.Beta.Tunnels.Certificates.New(ctx, tunnel.id, anthropic.BetaTunnelCertificateNewParams{
			CaCertificatePem: caCert,
		})
		if err != nil {
			return fmt.Errorf("registering certificate: %w", err)
		}
		slog.Info("CA certificate registered")
	}

	tunnelToken, tokenVersion, err := resolveTunnelToken(ctx, client, cfg.Output, tunnel, transport, cfg.TokenVersion)
	if err != nil {
		return err
	}

	serverCert, err := cfg.Output.Read("tls.crt")
	if err != nil {
		return fmt.Errorf("reading existing server cert: %w", err)
	}
	serverKey, err := cfg.Output.Read("tls.key")
	if err != nil {
		return fmt.Errorf("reading existing server key: %w", err)
	}

	if serverCert != "" && serverKey != "" && !tunnel.changed {
		slog.Info("using existing server certificate from output")
	} else {
		slog.Info("generating server certificate", "domain", tunnel.domain, "duration", cfg.CertDuration)
		serverCertBytes, serverKeyBytes, err := GenerateServerCert([]byte(caCert), []byte(caKey), tunnel.domain, cfg.CertDuration)
		if err != nil {
			return fmt.Errorf("generating server cert: %w", err)
		}
		serverCert = string(serverCertBytes)
		serverKey = string(serverKeyBytes)
		slog.Info("server certificate generated")
	}

	slog.Info("writing outputs")
	outputs := map[string]string{
		"tunnel-id":     tunnel.id,
		"tunnel-domain": tunnel.domain,
		"ca.crt":        caCert,
		"ca.key":        caKey,
		"tls.crt":       serverCert,
		"tls.key":       serverKey,
	}
	if transport == TransportRelay {
		outputs["relay-token"] = tunnelToken
		outputs["relay-token-tunnel-id"] = tunnel.id
	} else {
		outputs["tunnel-token"] = tunnelToken
	}
	if tokenVersion != "" {
		outputs["token-version"] = tokenVersion
	}

	if err := cfg.Output.Write(outputs); err != nil {
		return fmt.Errorf("writing outputs: %w", err)
	}

	slog.Info("init completed successfully", "tunnel_id", tunnel.id, "domain", tunnel.domain)
	return nil
}

func resolveTunnelToken(
	ctx context.Context,
	client *anthropic.Client,
	output Output,
	tunnel obtainedTunnel,
	transport string,
	desiredVersion string,
) (string, string, error) {
	storedVersion, err := output.Read("token-version")
	if err != nil {
		return "", "", fmt.Errorf("reading stored token version: %w", err)
	}

	versionChanged := !tunnel.changed && desiredVersion != "" && desiredVersion != storedVersion
	effectiveVersion := storedVersion
	if desiredVersion != "" {
		effectiveVersion = desiredVersion
	}

	if versionChanged {
		slog.Info("token version changed; rotating tunnel token",
			"stored_version", storedVersion,
			"desired_version", desiredVersion,
		)
		return rotateTunnelToken(ctx, client, tunnel.id, effectiveVersion)
	}

	if transport == TransportRelay {
		if tunnel.issuedToken != "" {
			slog.Info("using the tunnel token returned by tunnel creation")
			return tunnel.issuedToken, effectiveVersion, nil
		}

		storedToken, err := output.Read("relay-token")
		if err != nil {
			return "", "", fmt.Errorf("reading stored relay token: %w", err)
		}
		boundTunnelID, err := output.Read("relay-token-tunnel-id")
		if err != nil {
			return "", "", fmt.Errorf("reading stored tunnel token binding: %w", err)
		}

		if storedToken != "" && boundTunnelID == tunnel.id {
			slog.Info("keeping the stored tunnel token (relay tokens are issued once and not re-read from the API)")
			return storedToken, effectiveVersion, nil
		}

		if storedToken == "" {
			slog.Info("no tunnel token stored for this tunnel; issuing one with rotate_token")
		} else {
			slog.Info("stored tunnel token is not bound to this tunnel; issuing a new one with rotate_token",
				"bound_to", boundTunnelID,
				"tunnel_id", tunnel.id,
			)
		}
		return rotateTunnelToken(ctx, client, tunnel.id, effectiveVersion)
	}

	slog.Info("revealing tunnel token")
	tokenResp, err := client.Beta.Tunnels.RevealToken(ctx, tunnel.id, anthropic.BetaTunnelRevealTokenParams{})
	if err != nil {
		return "", "", fmt.Errorf("revealing token: %w", err)
	}
	slog.Info("tunnel token revealed")
	return tokenResp.TunnelToken, effectiveVersion, nil
}

func rotateTunnelToken(ctx context.Context, client *anthropic.Client, tunnelID, version string) (string, string, error) {
	tokenResp, err := client.Beta.Tunnels.RotateToken(ctx, tunnelID, anthropic.BetaTunnelRotateTokenParams{})
	if err != nil {
		return "", "", fmt.Errorf("rotating token: %w", err)
	}

	extras := parseTunnelExtras(tokenResp.RawJSON())
	token := extras.issuedToken("rotate_token")
	if token == "" {
		token = tokenResp.TunnelToken
	} else if tokenResp.TunnelToken != "" && tokenResp.TunnelToken != token {
		slog.Warn("rotate_token response carries different tunnel tokens in transport.token and the top-level tunnel_token field; using transport.token")
	}

	if token == "" {
		return "", "", fmt.Errorf("rotate_token returned no tunnel token")
	}

	slog.Info("tunnel token rotated")
	return token, version, nil
}
