package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/anthropics/mcp-gateway/internal/setup"
)

var (
	flagTunnelID *string
	flagAPIToken *string
)

func registerAuthFlags(fs *flag.FlagSet) {
	flagTunnelID = fs.String("tunnel-id", "", "Tunnel ID to attach to (or TUNNEL_ID env var); when omitted, a new tunnel is created")
	flagAPIToken = fs.String("api-token", "", "Anthropic API bearer token (or API_TOKEN env var); ignored when WIF env vars are set")
}

func resolveInitParams() (setup.AuthConfig, string, error) {
	tunnelID := *flagTunnelID
	if tunnelID == "" {
		tunnelID = os.Getenv("TUNNEL_ID")
	}

	federationRuleID := os.Getenv("ANTHROPIC_FEDERATION_RULE_ID")
	orgID := os.Getenv("ANTHROPIC_ORGANIZATION_ID")
	identityTokenFile := os.Getenv("ANTHROPIC_IDENTITY_TOKEN_FILE")
	identityToken := os.Getenv("ANTHROPIC_IDENTITY_TOKEN")

	if federationRuleID != "" || orgID != "" || identityTokenFile != "" || identityToken != "" {
		if federationRuleID == "" || orgID == "" {
			return setup.AuthConfig{}, "", fmt.Errorf("incomplete WIF credentials: ANTHROPIC_FEDERATION_RULE_ID and ANTHROPIC_ORGANIZATION_ID are both required")
		}
		if identityTokenFile != "" && identityToken != "" {
			return setup.AuthConfig{}, "", fmt.Errorf("ANTHROPIC_IDENTITY_TOKEN and ANTHROPIC_IDENTITY_TOKEN_FILE are mutually exclusive; set one")
		}
		if identityTokenFile == "" && identityToken == "" {
			return setup.AuthConfig{}, "", fmt.Errorf("incomplete WIF credentials: set ANTHROPIC_IDENTITY_TOKEN_FILE or ANTHROPIC_IDENTITY_TOKEN")
		}
		if identityTokenFile != "" {
			slog.Info("authenticating via Workload Identity Federation",
				"federation_rule_id", federationRuleID,
				"identity_token_file", identityTokenFile,
			)
		} else {
			slog.Info("authenticating via Workload Identity Federation",
				"federation_rule_id", federationRuleID,
				"identity_token", "<env>",
			)
		}
		serviceAccountID := os.Getenv("ANTHROPIC_SERVICE_ACCOUNT_ID")
		workspaceID := os.Getenv("ANTHROPIC_WORKSPACE_ID")
		return setup.AuthConfig{
			OIDCFederation: &setup.OIDCFederationAuth{
				FederationRuleID:  federationRuleID,
				OrganizationID:    orgID,
				ServiceAccountID:  serviceAccountID,
				WorkspaceID:       workspaceID,
				IdentityTokenFile: identityTokenFile,
				IdentityToken:     identityToken,
			},
		}, tunnelID, nil
	}

	apiToken := *flagAPIToken
	if apiToken == "" {
		apiToken = os.Getenv("API_TOKEN")
	}
	apiToken = strings.TrimSpace(apiToken)
	if apiToken == "" {
		return setup.AuthConfig{}, "", fmt.Errorf("no credentials: set ANTHROPIC_FEDERATION_RULE_ID + ANTHROPIC_ORGANIZATION_ID + ANTHROPIC_IDENTITY_TOKEN_FILE for WIF, or --api-token / API_TOKEN for a bearer")
	}

	slog.Info("authenticating via bearer token")
	return setup.AuthConfig{
		BearerToken: &setup.BearerTokenAuth{
			Token: apiToken,
		},
	}, tunnelID, nil
}
