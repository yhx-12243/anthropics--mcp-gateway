package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadValidateRoutesAndSNI(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	_ = os.WriteFile(certFile, []byte("cert"), 0o600)
	_ = os.WriteFile(keyFile, []byte("key"), 0o600)

	cfgPath := filepath.Join(dir, "config.yaml")
	content := `
listen_addr: "0.0.0.0:8443"
tunnel_domain: "ABC.Tunnel.Anthropic.com"
log_level: "debug"
extra_typo: 123
tls:
  cert_file: "` + certFile + `"
  key_file: "` + keyFile + `"
routes:
  Wiki: "http://10.0.0.5:8080"
  full.example.com: "http://192.168.1.10:9000"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if time.Duration(cfg.ShutdownTimeout) != 30*time.Second {
		t.Fatalf("default ShutdownTimeout = %v, want 30s", time.Duration(cfg.ShutdownTimeout))
	}
	if cfg.TunnelDomain != "abc.tunnel.anthropic.com" {
		t.Fatalf("TunnelDomain = %q", cfg.TunnelDomain)
	}
	if len(cfg.UnknownKeys) != 1 || !strings.Contains(cfg.UnknownKeys[0], `"extra_typo"`) {
		t.Fatalf("UnknownKeys = %v", cfg.UnknownKeys)
	}

	if r := cfg.LookupRoute("WIKI.abc.tunnel.anthropic.com"); r == nil || r.Host != "10.0.0.5" || r.Port != "8080" {
		t.Fatalf("LookupRoute prefix failed: %+v", r)
	}
	if r := cfg.LookupRoute("FULL.example.com"); r == nil || r.Host != "192.168.1.10" {
		t.Fatalf("LookupRoute exact failed: %+v", r)
	}

	if !cfg.SNIAllowed("wiki.abc.tunnel.anthropic.com") {
		t.Fatalf("expected subdomain under tunnel_domain to be allowed")
	}
	if !cfg.SNIAllowed("full.example.com") {
		t.Fatalf("expected full dotted route host to be allowed")
	}
	if cfg.SNIAllowed("wiki") {
		t.Fatalf("bare prefix without dot must not match SNI")
	}
	if cfg.SNIAllowed("evil.other.com") {
		t.Fatalf("unrelated host must be rejected")
	}
}

func TestLocalTunnelClientStrictness(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	content := `
listen_addr: "127.0.0.1:8443"
local_tunnel_client: true
unknown_field: true
tls:
  cert_file: "/tmp/a.crt"
  key_file: "/tmp/a.key"
routes:
  app: "http://10.0.0.1:8080"
`
	_ = os.WriteFile(cfgPath, []byte(content), 0o600)
	_, err := Load(cfgPath)
	if err == nil || !strings.Contains(err.Error(), "unknown key") {
		t.Fatalf("expected unknown key error in local_tunnel_client mode, got %v", err)
	}
}

func TestMultiDocumentRejected(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	content := "listen_addr: :8443\n---\nlisten_addr: :9443\n"
	_ = os.WriteFile(cfgPath, []byte(content), 0o600)

	_, err := Load(cfgPath)
	if err == nil || !strings.Contains(err.Error(), "exactly one YAML document") {
		t.Fatalf("expected multi-doc error, got %v", err)
	}
}

func TestParseRouteErrors(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"", "empty upstream"},
		{"10.0.0.1:8080", "missing scheme"},
		{"http://10.0.0.1:8080/mcp", "path not allowed in upstream"},
		{"http://user@10.0.0.1:8080", "user info, query and fragment are not allowed"},
		{"http://10.0.0.1:99999", "not a number between 1 and 65535"},
	}
	for _, tc := range cases {
		_, err := parseRoute(tc.raw)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("parseRoute(%q) = %v, want substring %q", tc.raw, err, tc.want)
		}
	}
}
