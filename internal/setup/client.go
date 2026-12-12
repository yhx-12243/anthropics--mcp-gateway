package setup

import (
	"context"
	"errors"
	"time"

	anthropic "github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"
)

const betaHeaderValue = "mcp-tunnels-2026-06-22"

type AuthConfig struct {
	OIDCFederation *OIDCFederationAuth
	BearerToken    *BearerTokenAuth
}

type OIDCFederationAuth struct {
	FederationRuleID  string
	OrganizationID    string
	ServiceAccountID  string
	WorkspaceID       string
	IdentityTokenFile string
	IdentityToken     string
}

type BearerTokenAuth struct {
	Token string
}

func NewSDKClient(auth AuthConfig, apiURL string) (*anthropic.Client, error) {
	opts := []option.RequestOption{
		option.WithHeaderAdd("anthropic-beta", betaHeaderValue),
		option.WithRequestTimeout(30 * time.Second),
	}
	if apiURL != "" {
		opts = append(opts, option.WithBaseURL(apiURL))
	}

	switch {
	case auth.OIDCFederation != nil:
		oidc := auth.OIDCFederation
		if oidc.IdentityTokenFile != "" && oidc.IdentityToken != "" {
			return nil, errors.New("auth.oidcFederation: identityTokenFile and identityToken are mutually exclusive")
		}
		var provider option.IdentityTokenFunc
		switch {
		case oidc.IdentityTokenFile != "":
			provider = option.IdentityTokenFile(oidc.IdentityTokenFile)
		case oidc.IdentityToken != "":
			provider = func(context.Context) (string, error) {
				return oidc.IdentityToken, nil
			}
		default:
			return nil, errors.New("auth.oidcFederation: identityTokenFile or identityToken is required")
		}
		opts = append(opts, option.WithFederationTokenProvider(provider, option.FederationOptions{
			FederationRuleID: oidc.FederationRuleID,
			OrganizationID:   oidc.OrganizationID,
			ServiceAccountID: oidc.ServiceAccountID,
			WorkspaceID:      oidc.WorkspaceID,
		}))
	case auth.BearerToken != nil:
		opts = append(opts, option.WithAuthToken(auth.BearerToken.Token))
	default:
		return nil, errors.New("managed mode requires one of auth.oidcFederation or auth.bearerToken")
	}

	c := anthropic.NewClient(opts...)
	return &c, nil
}
