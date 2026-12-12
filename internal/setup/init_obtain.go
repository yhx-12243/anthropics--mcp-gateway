package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	anthropic "github.com/anthropics/anthropic-sdk-go"
)

var transportRemediation = map[string]string{
	TransportRelay:      "install mcp-tunnel chart 3.x",
	TransportCloudflare: "install mcp-tunnel chart 2.x",
}

type obtainedTunnel struct {
	id          string
	domain      string
	transport   string
	issuedToken string
	changed     bool
}

type tokenObject struct {
	TunnelToken string `json:"tunnel_token"`
}

type transportField struct {
	Type  string
	Token *tokenObject
}

type tunnelExtras struct {
	Transport transportField `json:"transport"`
	Token     *tokenObject   `json:"token"`
}

func (f *transportField) UnmarshalJSON(data []byte) error {
	*f = transportField{}

	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		f.Type = s
		return nil
	}

	var typed struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(data, &typed); err == nil {
		f.Type = typed.Type
	}

	var withToken struct {
		Token *tokenObject `json:"token"`
	}
	if err := json.Unmarshal(data, &withToken); err == nil {
		f.Token = withToken.Token
	}

	return nil
}

func (e tunnelExtras) issuedToken(endpoint string) string {
	var transportToken string
	if e.Transport.Token != nil {
		transportToken = e.Transport.Token.TunnelToken
	}
	var topToken string
	if e.Token != nil {
		topToken = e.Token.TunnelToken
	}
	if transportToken == "" {
		return topToken
	}
	if topToken != "" && topToken != transportToken {
		slog.Warn("response carries different tunnel tokens in transport.token and the top-level token field; using transport.token",
			"endpoint", endpoint,
		)
	}
	return transportToken
}

func parseTunnelExtras(raw string) tunnelExtras {
	var extras tunnelExtras
	if raw == "" {
		return extras
	}
	_ = json.Unmarshal([]byte(raw), &extras)
	return extras
}

func obtainTunnel(ctx context.Context, client *anthropic.Client, targetID, existingID string, cfg InitConfig) (obtainedTunnel, error) {
	switched := cfg.TunnelID != "" && cfg.TunnelID != existingID

	if targetID != "" {
		slog.Info("verifying tunnel with API", "tunnel_id", targetID)
		tunnel, err := client.Beta.Tunnels.Get(ctx, targetID, anthropic.BetaTunnelGetParams{})
		if err == nil {
			extras := parseTunnelExtras(tunnel.RawJSON())
			slog.Info("tunnel verified",
				"tunnel_id", targetID,
				"domain", tunnel.Domain,
				"transport", extras.Transport.Type,
			)
			return obtainedTunnel{
				id:        targetID,
				domain:    tunnel.Domain,
				transport: extras.Transport.Type,
				changed:   switched,
			}, nil
		}
		if !isNotFound(err) {
			return obtainedTunnel{}, fmt.Errorf("getting tunnel: %w", err)
		}
		if cfg.TunnelID != "" {
			return obtainedTunnel{}, fmt.Errorf("tunnel %s not found", cfg.TunnelID)
		}
		slog.Warn("stored tunnel ID not found on server; creating a new tunnel", "stale_tunnel_id", targetID)
	}

	createParams := anthropic.BetaTunnelNewParams{}
	if cfg.DisplayName != "" {
		createParams.DisplayName = anthropic.String(cfg.DisplayName)
	}
	slog.Info("creating tunnel", "display_name", cfg.DisplayName)
	tunnel, err := client.Beta.Tunnels.New(ctx, createParams)
	if err != nil {
		return obtainedTunnel{}, fmt.Errorf("creating tunnel: %w", err)
	}

	extras := parseTunnelExtras(tunnel.RawJSON())
	issuedToken := extras.issuedToken("create")
	result := obtainedTunnel{
		id:          tunnel.ID,
		domain:      tunnel.Domain,
		transport:   extras.Transport.Type,
		issuedToken: issuedToken,
		changed:     true,
	}
	slog.Info("tunnel created",
		"tunnel_id", tunnel.ID,
		"domain", tunnel.Domain,
		"transport", result.transport,
		"token_in_response", issuedToken != "",
	)
	return result, nil
}

func checkTransport(tunnel obtainedTunnel, configured string) error {
	if tunnel.transport == "" {
		if configured != TransportCloudflare {
			slog.Info("tunnel transport not reported by the API; using the configured one",
				"tunnel_id", tunnel.id,
				"configured_transport", configured,
			)
		}
		return nil
	}
	if tunnel.transport == configured {
		return nil
	}
	remediation := transportRemediation[tunnel.transport]
	if remediation == "" {
		remediation = "this deployment cannot serve it"
	}
	return fmt.Errorf(
		"tunnel %s uses the %s transport, but this deployment runs the %s transport: %s. No certificate was registered and no token was issued",
		tunnel.id, tunnel.transport, configured, remediation,
	)
}

func isNotFound(err error) bool {
	var apiErr *anthropic.Error
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}
