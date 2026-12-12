package setup

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"time"
)

type RenewConfig struct {
	Output       Output
	CertDuration time.Duration
	RenewBefore  time.Duration
}

func RunRenew(cfg RenewConfig) error {
	if cfg.RenewBefore > 0 {
		skip, err := shouldSkipRenewal(cfg.Output, cfg.RenewBefore)
		if err != nil {
			return err
		}
		if skip {
			return nil
		}
	}

	caCertPEM, err := cfg.Output.Read("ca.crt")
	if err != nil {
		return fmt.Errorf("reading CA cert: %w", err)
	}
	if caCertPEM == "" {
		return fmt.Errorf("CA certificate not found in output; run init first")
	}

	caKeyPEM, err := cfg.Output.Read("ca.key")
	if err != nil {
		return fmt.Errorf("reading CA key: %w", err)
	}
	if caKeyPEM == "" {
		return fmt.Errorf("CA key not found in output; run init first")
	}

	domain, err := cfg.Output.Read("tunnel-domain")
	if err != nil {
		return fmt.Errorf("reading tunnel domain: %w", err)
	}
	if domain == "" {
		return fmt.Errorf("tunnel domain not found in output; run init first")
	}

	slog.Info("generating new server certificate", "domain", domain, "duration", cfg.CertDuration)

	serverCertPEM, serverKeyPEM, err := GenerateServerCert([]byte(caCertPEM), []byte(caKeyPEM), domain, cfg.CertDuration)
	if err != nil {
		return fmt.Errorf("generating server cert: %w", err)
	}

	if err := cfg.Output.Write(map[string]string{
		"tls.crt": string(serverCertPEM),
		"tls.key": string(serverKeyPEM),
	}); err != nil {
		return fmt.Errorf("writing server cert: %w", err)
	}

	slog.Info("certificate renewal completed successfully", "domain", domain)
	return nil
}

func shouldSkipRenewal(output Output, renewBefore time.Duration) (bool, error) {
	certPEM, err := output.Read("tls.crt")
	if err != nil {
		return false, fmt.Errorf("reading existing server cert: %w", err)
	}
	if certPEM == "" {
		slog.Info("no existing server certificate; renewing")
		return false, nil
	}

	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		slog.Warn("existing server certificate is not valid PEM; renewing")
		return false, nil
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		slog.Warn("existing server certificate failed to parse; renewing", "error", err)
		return false, nil
	}

	timeLeft := time.Until(cert.NotAfter)
	if timeLeft > renewBefore {
		slog.Info("server certificate not yet due for renewal; skipping",
			"expires_at", cert.NotAfter.UTC().Format(time.RFC3339),
			"time_left", timeLeft.Round(time.Hour),
			"renew_before", renewBefore,
		)
		return true, nil
	}

	slog.Info("server certificate due for renewal",
		"expires_at", cert.NotAfter.UTC().Format(time.RFC3339),
		"time_left", timeLeft.Round(time.Hour),
	)
	return false, nil
}
