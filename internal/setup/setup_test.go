package setup

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGenerateCAAndServerCert(t *testing.T) {
	caCertPEM, caKeyPEM, err := GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA failed: %v", err)
	}

	caBlock, _ := pem.Decode(caCertPEM)
	if caBlock == nil || caBlock.Type != "CERTIFICATE" {
		t.Fatalf("invalid CA cert PEM")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate CA: %v", err)
	}
	if !caCert.IsCA || !caCert.BasicConstraintsValid || !caCert.MaxPathLenZero {
		t.Fatalf("CA BasicConstraints mismatch: IsCA=%v BasicConstraintsValid=%v MaxPathLenZero=%v",
			caCert.IsCA, caCert.BasicConstraintsValid, caCert.MaxPathLenZero)
	}
	if caCert.Subject.CommonName != "MCP Tunnel CA" {
		t.Fatalf("CA CN = %q, want MCP Tunnel CA", caCert.Subject.CommonName)
	}
	if len(caCert.SubjectKeyId) != 32 {
		t.Fatalf("CA SKI len = %d, want 32", len(caCert.SubjectKeyId))
	}
	if caCert.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != (x509.KeyUsageCertSign | x509.KeyUsageCRLSign) {
		t.Fatalf("unexpected CA KeyUsage: %v", caCert.KeyUsage)
	}

	keyBlock, _ := pem.Decode(caKeyPEM)
	if keyBlock == nil || keyBlock.Type != "EC PRIVATE KEY" {
		t.Fatalf("invalid CA key PEM")
	}
	caKey, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatalf("ParseECPrivateKey: %v", err)
	}
	if caKey.Curve != elliptic.P256() {
		t.Fatalf("CA key curve = %v, want P-256", caKey.Curve)
	}

	srvCertPEM, srvKeyPEM, err := GenerateServerCert(caCertPEM, caKeyPEM, "abc123.tunnel.anthropic.com", 90*24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateServerCert failed: %v", err)
	}

	srvBlock, _ := pem.Decode(srvCertPEM)
	srvCert, err := x509.ParseCertificate(srvBlock.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate server: %v", err)
	}
	if srvCert.Subject.CommonName != "*.abc123.tunnel.anthropic.com" {
		t.Fatalf("server CN = %q", srvCert.Subject.CommonName)
	}
	if len(srvCert.DNSNames) != 1 || srvCert.DNSNames[0] != "*.abc123.tunnel.anthropic.com" {
		t.Fatalf("server DNSNames = %v", srvCert.DNSNames)
	}

	srvKeyBlock, _ := pem.Decode(srvKeyPEM)
	if srvKeyBlock == nil || srvKeyBlock.Type != "RSA PRIVATE KEY" {
		t.Fatalf("invalid server key PEM")
	}
	srvKey, err := x509.ParsePKCS1PrivateKey(srvKeyBlock.Bytes)
	if err != nil {
		t.Fatalf("ParsePKCS1PrivateKey: %v", err)
	}
	if srvKey.N.BitLen() != 4096 {
		t.Fatalf("server RSA bits = %d, want 4096", srvKey.N.BitLen())
	}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	if _, err := srvCert.Verify(x509.VerifyOptions{
		Roots:   pool,
		DNSName: "wiki.abc123.tunnel.anthropic.com",
	}); err != nil {
		t.Fatalf("server cert failed chain verification: %v", err)
	}
	if _, ok := caCert.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("expected ECDSA CA pubkey")
	}
	if _, ok := srvCert.PublicKey.(*rsa.PublicKey); !ok {
		t.Fatalf("expected RSA server pubkey")
	}
}

func TestTransportFieldAndExtras(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		wantType  string
		wantToken string
	}{
		{
			name:      "string transport",
			raw:       `{"transport":"cloudflare","token":{"tunnel_token":"top-tok"}}`,
			wantType:  "cloudflare",
			wantToken: "top-tok",
		},
		{
			name:      "object transport with nested token preferred over top-level",
			raw:       `{"transport":{"type":"relay","token":{"tunnel_token":"nested-tok"}},"token":{"tunnel_token":"top-tok"}}`,
			wantType:  "relay",
			wantToken: "nested-tok",
		},
		{
			name:      "object transport without nested token falls back to top-level",
			raw:       `{"transport":{"type":"relay"},"token":{"tunnel_token":"top-tok"}}`,
			wantType:  "relay",
			wantToken: "top-tok",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			extras := parseTunnelExtras(tc.raw)
			if extras.Transport.Type != tc.wantType {
				t.Fatalf("transport = %q, want %q", extras.Transport.Type, tc.wantType)
			}
			if got := extras.issuedToken("create"); got != tc.wantToken {
				t.Fatalf("issuedToken = %q, want %q", got, tc.wantToken)
			}
		})
	}
}

func TestDirOutputAndRenew(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	out := &DirOutput{Dir: dir}

	v, err := out.Read("missing")
	if err != nil || v != "" {
		t.Fatalf("Read missing = (%q, %v), want empty nil", v, err)
	}

	caCert, caKey, err := GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	if err := out.Write(map[string]string{
		"ca.crt":        string(caCert),
		"ca.key":        string(caKey),
		"tunnel-domain": "demo.tunnel.anthropic.com",
	}); err != nil {
		t.Fatalf("Write: %v", err)
	}

	info, err := os.Stat(filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatalf("Stat ca.key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("ca.key perm = %o, want 600", info.Mode().Perm())
	}

	if err := RunRenew(RenewConfig{
		Output:       out,
		CertDuration: 90 * 24 * time.Hour,
		RenewBefore:  30 * 24 * time.Hour,
	}); err != nil {
		t.Fatalf("RunRenew initial: %v", err)
	}

	firstCert, err := out.Read("tls.crt")
	if err != nil || firstCert == "" {
		t.Fatalf("expected tls.crt after renew")
	}

	// RenewBefore=30d with 90d cert should skip renewal and leave tls.crt unchanged.
	if err := RunRenew(RenewConfig{
		Output:       out,
		CertDuration: 90 * 24 * time.Hour,
		RenewBefore:  30 * 24 * time.Hour,
	}); err != nil {
		t.Fatalf("RunRenew skip: %v", err)
	}
	secondCert, _ := out.Read("tls.crt")
	if secondCert != firstCert {
		t.Fatalf("expected renewal to be skipped")
	}
}

func TestK8sSecretOutput(t *testing.T) {
	store := map[string]string{}
	var patchCT string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case http.MethodGet:
			if len(store) == 0 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(k8sSecret{Data: store})
		case http.MethodPost:
			var body struct {
				Data map[string]string `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			for k, v := range body.Data {
				store[k] = v
			}
			w.WriteHeader(http.StatusCreated)
		case http.MethodPatch:
			patchCT = r.Header.Get("Content-Type")
			var body struct {
				Data map[string]string `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			for k, v := range body.Data {
				store[k] = v
			}
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	k := &K8sSecretOutput{
		SecretName: "mcp-tunnel",
		Namespace:  "default",
		APIServer:  srv.URL,
		Token:      "tok",
		HTTPClient: srv.Client(),
	}

	if err := k.Write(map[string]string{"tunnel-id": "tnl_1"}); err != nil {
		t.Fatalf("Write create: %v", err)
	}
	got, err := k.Read("tunnel-id")
	if err != nil || got != "tnl_1" {
		t.Fatalf("Read = (%q, %v), want tnl_1", got, err)
	}

	if err := k.Write(map[string]string{"tunnel-domain": "x.example.com"}); err != nil {
		t.Fatalf("Write patch: %v", err)
	}
	if patchCT != "application/strategic-merge-patch+json" {
		t.Fatalf("patch Content-Type = %q", patchCT)
	}
	if raw, _ := base64.StdEncoding.DecodeString(store["tunnel-id"]); string(raw) != "tnl_1" {
		t.Fatalf("existing key lost during patch: %q", string(raw))
	}
}

func TestRunInitRelayFlow(t *testing.T) {
	var certRegistered bool
	var rotateCalls int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("anthropic-beta"), "mcp-tunnels-2026-06-22") {
			t.Errorf("missing beta header: %q", r.Header.Get("anthropic-beta"))
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/tunnels":
			_, _ = w.Write([]byte(`{"id":"tnl_new","domain":"demo.tunnel.anthropic.com","type":"tunnel","transport":{"type":"relay","token":{"tunnel_token":"relay-tok-1"}}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/tunnels/tnl_new":
			_, _ = w.Write([]byte(`{"id":"tnl_new","domain":"demo.tunnel.anthropic.com","type":"tunnel","transport":"relay"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/tunnels/tnl_new/certificates":
			certRegistered = true
			_, _ = w.Write([]byte(`{"id":"tcrt_1","tunnel_id":"tnl_new","type":"tunnel_certificate"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/tunnels/tnl_new/rotate_token":
			rotateCalls++
			_, _ = w.Write([]byte(`{"id":"ttok_2","tunnel_token":"relay-tok-2","type":"tunnel_token"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	out := &DirOutput{Dir: filepath.Join(t.TempDir(), "state")}
	cfg := InitConfig{
		APIURL:       srv.URL,
		Auth:         AuthConfig{BearerToken: &BearerTokenAuth{Token: "test-token"}},
		Output:       out,
		CertDuration: 24 * time.Hour,
		TokenVersion: "1",
		Transport:    TransportRelay,
		DisplayName:  "demo",
	}

	if err := RunInit(cfg); err != nil {
		t.Fatalf("RunInit 1st run: %v", err)
	}
	if !certRegistered {
		t.Fatalf("expected CA cert to be registered")
	}
	if tok, _ := out.Read("relay-token"); tok != "relay-tok-1" {
		t.Fatalf("relay-token = %q, want relay-tok-1", tok)
	}
	if bound, _ := out.Read("relay-token-tunnel-id"); bound != "tnl_new" {
		t.Fatalf("relay-token-tunnel-id = %q, want tnl_new", bound)
	}

	// Second run with same token version keeps stored relay token without rotating.
	if err := RunInit(cfg); err != nil {
		t.Fatalf("RunInit 2nd run: %v", err)
	}
	if rotateCalls != 0 {
		t.Fatalf("expected 0 rotate calls on unchanged version, got %d", rotateCalls)
	}

	// Third run with bumped token version triggers rotation.
	cfg.TokenVersion = "2"
	if err := RunInit(cfg); err != nil {
		t.Fatalf("RunInit 3rd run: %v", err)
	}
	if rotateCalls != 1 {
		t.Fatalf("expected 1 rotate call, got %d", rotateCalls)
	}
	if tok, _ := out.Read("relay-token"); tok != "relay-tok-2" {
		t.Fatalf("relay-token after rotation = %q, want relay-tok-2", tok)
	}
}
